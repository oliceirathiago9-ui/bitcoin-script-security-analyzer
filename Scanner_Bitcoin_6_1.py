"""Bitcoin Script Security Analyzer 6.1 - auditoria passiva.
Windows 11, Python com tkinter, curl.exe. Nunca assina ou transmite transacoes.
"""
import csv
import html
import json
import queue
import re
import subprocess
import threading
import tkinter as tk
from collections import Counter
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

API = {'Mainnet': 'https://mempool.space/api', 'Testnet4': 'https://mempool.space/testnet4/api'}
FIELDS = ['rede','bloco','txid','lado','indice','valor_sats','btc','tipo','avaliacao','witness','endereco','script_hex','utxo_txid','utxo_indice']

def fetch(url):
    p = subprocess.run(['curl.exe','--fail','--silent','--show-error','--connect-timeout','12','--max-time','40',url],capture_output=True,text=True,timeout=45,check=True)
    return p.stdout.strip()

def classify(h):
    try: b=bytes.fromhex(h)
    except (ValueError,TypeError): return 'Invalido','Nao classificado'
    if len(b)>=4:
        op,n=b[:2]
        v=0 if op==0 else op-0x50 if 0x51<=op<=0x60 else None
        if v is not None and 2<=n<=40 and len(b)==n+2:
            if v==0:
                return {20:('P2WPKH','Assinatura e chave publica'),32:('P2WSH','Depende do witness script')}.get(n,('SegWit v0 invalido','Comprimento invalido por consenso'))
            if v==1:
                return ('Taproot','Regras Taproot') if n==32 else ('ALERTA: SegWit v1 fora do Taproot','Sem regras Taproot para este comprimento')
            return f'SegWit v{v} (revisar)','Verificar regras de consenso atuais'
    if len(b)==25 and b[:3]==bytes.fromhex('76a914') and b[-2:]==bytes.fromhex('88ac'): return 'P2PKH','Assinatura e chave publica'
    if len(b)==23 and b[:2]==bytes.fromhex('a914') and b[-1:]==bytes.fromhex('87'): return 'P2SH','Depende do redeem script'
    if b.startswith(b'\x6a'): return 'OP_RETURN','Nao gastavel'
    return 'Outro','Indeterminado'

def rows_for(tx,net,block):
    rows=[]
    for side,items in [('entrada',tx.get('vin',[])),('saida',tx.get('vout',[]))]:
        for i,item in enumerate(items):
            if side=='entrada':
                if item.get('is_coinbase') or not item.get('prevout'): continue
                out=item['prevout']; witness=len(item.get('witness',[])); origin=item.get('txid'); oi=item.get('vout')
            else:
                out=item; witness=''; origin=tx['txid']; oi=i
            typ,assessment=classify(out.get('scriptpubkey',''))
            sats=out.get('value',0)
            rows.append(dict(rede=net,bloco=block,txid=tx['txid'],lado=side,indice=i,valor_sats=sats,btc=f'{sats/100000000:.8f}',tipo=typ,avaliacao=assessment,witness=witness,endereco=out.get('scriptpubkey_address',''),script_hex=out.get('scriptpubkey',''),utxo_txid=origin,utxo_indice=oi))
    return rows

class App:
    def __init__(self,root):
        self.root=root; root.title('Bitcoin Script Security Analyzer 6.1 | Somente leitura'); root.geometry('1240x780'); root.minsize(800,540)
        self.q=queue.Queue(); self.rows=[]; self.info={}; self.dark=tk.BooleanVar(value=False)
        self.net=tk.StringVar(value='Mainnet'); self.mode=tk.StringVar(value='Bloco'); self.block=tk.StringVar(value='979794'); self.txid=tk.StringVar(value='2a4e094a33d22b053dfa26478923b8afe75ddb856fa0a187f8f093b77a6a24c2'); self.address=tk.StringVar(); self.limit=tk.StringVar(value='25'); self.filter=tk.StringVar(value='Todos'); self.status=tk.StringVar(value='Pronto. Consultas publicas, sem movimentar fundos.')
        self.style=ttk.Style(root); self.style.theme_use('clam')
        self.style.configure('Title.TLabel',font=('Segoe UI',15,'bold'))
        header=ttk.Frame(root,padding=12); header.pack(fill='x')
        ttk.Label(header,text='BITCOIN SCRIPT SECURITY ANALYZER 6.1',style='Title.TLabel').pack(anchor='w')
        ttk.Label(header,text='Blocos  |  TXID  |  Enderecos  |  Auditoria passiva').pack(anchor='w')
        controls=ttk.Frame(root,padding=(12,2)); controls.pack(fill='x')
        self.add_control(controls,'Rede',self.net,0,12,['Mainnet','Testnet4'])
        self.add_control(controls,'Modo',self.mode,1,12,['Bloco','TXID','Endereco'])
        self.add_control(controls,'Bloco',self.block,2,12)
        self.add_control(controls,'Limite (1-100)',self.limit,3,9)
        search=ttk.Frame(root,padding=(12,6)); search.pack(fill='x')
        ttk.Label(search,text='TXID (modo TXID)').grid(row=0,column=0,sticky='w')
        ttk.Label(search,text='Endereco (modo Endereco)').grid(row=0,column=1,sticky='w')
        ttk.Entry(search,textvariable=self.txid).grid(row=1,column=0,sticky='ew',padx=(0,10))
        ttk.Entry(search,textvariable=self.address).grid(row=1,column=1,sticky='ew')
        search.columnconfigure(0,weight=1); search.columnconfigure(1,weight=1)
        buttons=ttk.Frame(root,padding=(12,8)); buttons.pack(fill='x')
        self.run=ttk.Button(buttons,text='Analisar',command=self.analyze); self.run.pack(side='left',padx=(0,5))
        self.utxo=ttk.Button(buttons,text='Status UTXO',command=self.check_utxo,state='disabled'); self.utxo.pack(side='left',padx=5)
        self.csvbtn=ttk.Button(buttons,text='Exportar CSV',command=self.export_csv,state='disabled'); self.csvbtn.pack(side='left',padx=5)
        self.htmlbtn=ttk.Button(buttons,text='Relatorio HTML / Imprimir PDF',command=self.export_html,state='disabled'); self.htmlbtn.pack(side='left',padx=5)
        ttk.Checkbutton(buttons,text='Modo escuro',variable=self.dark,command=self.apply_theme).pack(side='right')
        filt=ttk.Frame(root,padding=(12,2)); filt.pack(fill='x')
        ttk.Label(filt,text='Filtrar:').pack(side='left',padx=(0,6))
        ttk.Combobox(filt,textvariable=self.filter,values=['Todos','Entradas','Saidas','Alertas'],state='readonly',width=14).pack(side='left')
        self.filter.trace_add('write',lambda *_:self.populate())
        self.summary=tk.StringVar(value='Transacoes: 0 | Entradas: 0 | Saidas: 0 | Alertas: 0')
        ttk.Label(root,textvariable=self.summary,padding=(12,6),font=('Segoe UI',11,'bold')).pack(fill='x')
        ttk.Label(root,textvariable=self.status,padding=(12,3),wraplength=1100).pack(fill='x')
        pane=ttk.Panedwindow(root,orient='vertical'); pane.pack(fill='both',expand=True,padx=12,pady=6)
        frame=ttk.Frame(pane); pane.add(frame,weight=4)
        cols=('lado','txid','indice','valor_sats','btc','tipo','witness','endereco','script_hex')
        self.tree=ttk.Treeview(frame,columns=cols,show='headings',selectmode='browse')
        for c,w in zip(cols,[85,270,65,110,115,240,75,270,310]):
            self.tree.heading(c,text=c.upper()); self.tree.column(c,width=w,minwidth=55,stretch=False)
        self.tree.grid(row=0,column=0,sticky='nsew'); frame.rowconfigure(0,weight=1); frame.columnconfigure(0,weight=1)
        sy=ttk.Scrollbar(frame,orient='vertical',command=self.tree.yview); sy.grid(row=0,column=1,sticky='ns')
        sx=ttk.Scrollbar(frame,orient='horizontal',command=self.tree.xview); sx.grid(row=1,column=0,sticky='ew')
        self.tree.configure(yscrollcommand=sy.set,xscrollcommand=sx.set)
        self.tree.bind('<<TreeviewSelect>>',self.details)
        bottom=ttk.Frame(pane); pane.add(bottom,weight=2)
        chart=ttk.LabelFrame(bottom,text='Distribuicao de scripts',padding=8); chart.pack(side='left',fill='both',expand=True,padx=(0,5))
        self.canvas=tk.Canvas(chart,height=160,highlightthickness=0); self.canvas.pack(fill='both',expand=True)
        detailframe=ttk.LabelFrame(bottom,text='Detalhes do registro',padding=8); detailframe.pack(side='left',fill='both',expand=True,padx=(5,0))
        self.detail=tk.Text(detailframe,height=9,wrap='word',font=('Consolas',9)); self.detail.pack(fill='both',expand=True)
        ttk.Label(root,text='Alertas sao indicios estruturais, nao comprovacao de vulnerabilidade, propriedade ou permissao de gasto.',padding=(12,5)).pack(fill='x')
        self.apply_theme(); root.after(120,self.poll)

    def add_control(self,parent,label,var,col,width,values=None):
        ttk.Label(parent,text=label).grid(row=0,column=col,sticky='w',padx=(0,5))
        if values: widget=ttk.Combobox(parent,textvariable=var,values=values,state='readonly',width=width)
        else: widget=ttk.Entry(parent,textvariable=var,width=width)
        widget.grid(row=1,column=col,sticky='ew',padx=(0,6)); parent.columnconfigure(col,weight=1 if col>=4 else 0)

    def apply_theme(self):
        dark=self.dark.get(); bg='#192332' if dark else '#f2f5f9'; fg='#eaf1f8' if dark else '#172638'; field='#25354a' if dark else '#ffffff'
        self.root.configure(bg=bg)
        self.style.configure('.',background=bg,foreground=fg)
        self.style.configure('TFrame',background=bg); self.style.configure('TLabel',background=bg,foreground=fg)
        self.style.configure('TLabelframe',background=bg,foreground=fg); self.style.configure('TLabelframe.Label',background=bg,foreground=fg)
        self.style.configure('TButton',background=field,foreground=fg,padding=6)
        self.style.configure('TEntry',fieldbackground=field,foreground=fg)
        self.style.configure('TCombobox',fieldbackground=field,foreground=fg)
        self.style.configure('Treeview',background=field,fieldbackground=field,foreground=fg,rowheight=24)
        self.style.map('Treeview',background=[('selected','#3a69a3')],foreground=[('selected','#ffffff')])
        self.tree.tag_configure('alert',background='#704312' if dark else '#ffe0bb',foreground='#ffffff' if dark else '#4b2300')
        self.canvas.configure(bg=field); self.detail.configure(bg=field,fg=fg,insertbackground=fg)
        self.draw_chart()

    def analyze(self):
        mode=self.mode.get(); net=self.net.get()
        try:
            limit=int(self.limit.get())
            if not 1<=limit<=100: raise ValueError
            if mode=='Bloco':
                value=int(self.block.get())
                if value<0: raise ValueError
            elif mode=='TXID':
                value=self.txid.get().strip().lower()
                if not re.fullmatch('[0-9a-f]{64}',value): raise ValueError
            else:
                value=self.address.get().strip()
                if not re.fullmatch('[a-zA-Z0-9]{14,90}',value): raise ValueError
        except ValueError:
            messagebox.showerror('Dados invalidos','Confira bloco, TXID, endereco e limite entre 1 e 100.'); return
        self.run.config(state='disabled'); self.status.set('Consultando Mempool.space...')
        threading.Thread(target=self.worker,args=(mode,net,value,limit),daemon=True).start()

    def worker(self,mode,net,value,limit):
        try:
            base=API[net]; txs=[]; height=''; note=''
            if mode=='Bloco':
                height=value; h=fetch(f'{base}/block-height/{height}')
                if not re.fullmatch('[0-9a-fA-F]{64}',h): raise ValueError('Hash invalido')
                for offset in range(0,limit,25):
                    batch=json.loads(fetch(f'{base}/block/{h}/txs/{offset}'))
                    txs.extend(batch[:limit-len(txs)])
                    if len(txs)>=limit or len(batch)<25: break
            elif mode=='TXID':
                tx=json.loads(fetch(f'{base}/tx/{value}')); txs=[tx]; height=tx.get('status',{}).get('block_height','Nao confirmado')
            else:
                # API retorna ate 25 transacoes confirmadas por pagina; a consulta e limitada.
                last=None
                while len(txs)<limit:
                    endpoint=f'{base}/address/{value}/txs/chain'
                    if last: endpoint+='/'+last
                    batch=json.loads(fetch(endpoint))
                    if not isinstance(batch,list) or not batch: break
                    txs.extend(batch[:limit-len(txs)])
                    if len(batch)<25: break
                    last=batch[-1]['txid']
                note='Historico confirmado consultado, ate o limite selecionado. Nao inclui mempool.'
            rows=[]
            for tx in txs:
                block=tx.get('status',{}).get('block_height',height)
                rows.extend(rows_for(tx,net,block))
            self.q.put(('done',(rows,len(txs),net,mode,note)))
        except (OSError,subprocess.SubprocessError,ValueError,KeyError) as e: self.q.put(('error',str(e)))

    def populate(self):
        if not hasattr(self,'tree'): return
        self.tree.delete(*self.tree.get_children())
        f=self.filter.get()
        for i,r in enumerate(self.rows):
            if f=='Entradas' and r['lado']!='entrada': continue
            if f=='Saidas' and r['lado']!='saida': continue
            if f=='Alertas' and not r['tipo'].startswith('ALERTA'): continue
            self.tree.insert('', 'end',iid=str(i),values=[r[k] for k in ('lado','txid','indice','valor_sats','btc','tipo','witness','endereco','script_hex')],tags=('alert',) if r['tipo'].startswith('ALERTA') else ())
        self.draw_chart()

    def draw_chart(self):
        if not hasattr(self,'canvas'): return
        c=self.canvas; c.delete('all'); counts=Counter(r['tipo'] for r in self.rows)
        if not counts: return
        width=max(c.winfo_width(),420); top=counts.most_common(6); biggest=max(counts.values())
        for i,(name,n) in enumerate(top):
            y=12+i*26; c.create_text(5,y+8,text=('SegWit v1 fora Taproot (alerta)' if name.startswith('ALERTA: SegWit v1') else name[:32]),anchor='w',fill='#eaf1f8' if self.dark.get() else '#172638',font=('Segoe UI',9))
            x=min(270,max(210,width//2)); bw=max(4,int(max(60,width-x-45)*n/biggest))
            c.create_rectangle(x,y+1,x+bw,y+17,fill='#e08a21' if name.startswith('ALERTA') else '#397ee0',outline='')
            c.create_text(x+bw+5,y+9,text=str(n),anchor='w',fill='#eaf1f8' if self.dark.get() else '#172638')

    def poll(self):
        try:
            while True:
                kind,payload=self.q.get_nowait()
                if kind=='done':
                    self.rows,n,net,mode,note=payload; self.info={'rede':net,'modo':mode,'transacoes':n,'observacao':note,'gerado_em':datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
                    self.detail.delete('1.0','end'); self.populate(); entries=sum(r['lado']=='entrada' for r in self.rows); alerts=sum(r['tipo'].startswith('ALERTA') for r in self.rows)
                    self.summary.set(f'Transacoes: {n} | Entradas: {entries} | Saidas: {len(self.rows)-entries} | Alertas: {alerts}')
                    self.status.set(f'Consulta concluida. {note} {len(self.rows)} registros.')
                    self.run.config(state='normal'); self.csvbtn.config(state='normal' if self.rows else 'disabled'); self.htmlbtn.config(state='normal' if self.rows else 'disabled'); self.utxo.config(state='normal' if self.rows else 'disabled')
                elif kind=='utxo': self.status.set(payload); self.utxo.config(state='normal')
                elif kind=='error':
                    self.status.set('Falha na consulta. Confira rede e dados.'); self.run.config(state='normal'); self.utxo.config(state='normal' if self.rows else 'disabled'); self.csvbtn.config(state='normal' if self.rows else 'disabled'); self.htmlbtn.config(state='normal' if self.rows else 'disabled'); messagebox.showerror('Erro',payload)
        except queue.Empty: pass
        self.root.after(120,self.poll)

    def selected(self):
        s=self.tree.selection(); return self.rows[int(s[0])] if s else None

    def details(self,event=None):
        r=self.selected(); self.detail.delete('1.0','end')
        if r: self.detail.insert('1.0','\n'.join(f'{k}: {v}' for k,v in r.items()))

    def check_utxo(self):
        r=self.selected()
        if not r: messagebox.showinfo('Selecione','Selecione uma linha da tabela.'); return
        self.utxo.config(state='disabled'); self.status.set('Consultando status do UTXO...')
        threading.Thread(target=self.utxo_worker,args=(r,),daemon=True).start()

    def utxo_worker(self,r):
        try:
            data=json.loads(fetch(f"{API[r['rede']]}/tx/{r['utxo_txid']}/outspend/{r['utxo_indice']}"))
            spent=data.get('spent'); state='JA GASTO' if spent is True else 'NAO GASTO (conforme API)' if spent is False else 'INDETERMINADO'
            extra=f" | gasto pela TX {data['txid']}" if spent and data.get('txid') else ''
            self.q.put(('utxo',f"UTXO {r['utxo_txid']}:{r['utxo_indice']} | {state}{extra}"))
        except (OSError,subprocess.SubprocessError,ValueError) as e: self.q.put(('error',str(e)))

    def export_csv(self):
        if not self.rows: return
        path=filedialog.asksaveasfilename(defaultextension='.csv',initialfile='bitcoin_auditoria_6_0.csv',filetypes=[('CSV','*.csv')])
        if not path: return
        try:
            with open(path,'w',newline='',encoding='utf-8-sig') as f:
                writer=csv.DictWriter(f,fieldnames=FIELDS); writer.writeheader(); writer.writerows(self.rows)
            self.status.set('CSV salvo: '+path)
        except OSError as e: messagebox.showerror('Erro',str(e))

    def export_html(self):
        if not self.rows: return
        path=filedialog.asksaveasfilename(defaultextension='.html',initialfile='relatorio_auditoria_bitcoin.html',filetypes=[('HTML','*.html')])
        if not path: return
        count=Counter(r['tipo'] for r in self.rows); alerts=[r for r in self.rows if r['tipo'].startswith('ALERTA')]
        esc=lambda v: html.escape(str(v),quote=True)
        summary=''.join(f'<li>{esc(k)}: <strong>{v}</strong></li>' for k,v in count.most_common())
        body=''.join('<tr'+(' class="alert"' if r in alerts else '')+'>'+''.join(f'<td>{esc(r[k])}</td>' for k in ('txid','lado','indice','btc','tipo','avaliacao','witness','script_hex'))+'</tr>' for r in self.rows)
        report=f'''<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Relatorio Bitcoin 6.0</title><style>body{{font:14px Arial,sans-serif;color:#172638;margin:32px}}h1{{color:#183d70}}.meta{{background:#edf4fc;padding:15px;border-radius:8px}}table{{border-collapse:collapse;width:100%;font-size:11px}}td,th{{border:1px solid #ccd4de;padding:7px;overflow-wrap:anywhere}}th{{background:#183d70;color:white}}tr.alert{{background:#fff0d7}}.small{{font-size:12px;color:#435369}}@media print{{body{{margin:10mm}}table{{font-size:9px}}tr{{break-inside:avoid}}}}</style><h1>Bitcoin Script Security Analyzer 6.1</h1><p>Relatorio de auditoria passiva de scripts Bitcoin</p><div class="meta"><p><b>Gerado:</b> {esc(self.info.get('gerado_em',''))}<br><b>Rede:</b> {esc(self.info.get('rede',''))}<br><b>Modo:</b> {esc(self.info.get('modo',''))}<br><b>Transacoes:</b> {self.info.get('transacoes',0)}<br><b>Registros:</b> {len(self.rows)}<br><b>Alertas:</b> {len(alerts)}</p></div><h2>Resumo dos tipos de script</h2><ul>{summary}</ul><h2>Evidencias tecnicas</h2><table><thead><tr><th>TXID</th><th>Lado</th><th>Indice</th><th>BTC</th><th>Tipo</th><th>Avaliacao</th><th>Witness</th><th>Script hex</th></tr></thead><tbody>{body}</tbody></table><h2>Interpretacao e recomendacoes</h2><p>Os alertas identificam formatos estruturais incomuns. Uma classificacao isolada nao demonstra explorabilidade, intencao, propriedade ou permissao para gastar fundos. Recomenda-se verificar regras de consenso aplicaveis, contexto da transacao, status do UTXO e documentacao tecnica antes de qualquer conclusao.</p><p class="small">Fonte de dados: API publica mempool.space. Ferramenta somente leitura. Relatorio gerado localmente; nenhuma transacao foi assinada ou transmitida.</p><p class="small">Para gerar PDF: abra este HTML no navegador e use Ctrl+P &gt; Salvar como PDF.</p></html>'''
        try:
            Path(path).write_text(report,encoding='utf-8'); self.status.set('Relatorio HTML salvo: '+path)
        except OSError as e: messagebox.showerror('Erro',str(e))

if __name__=='__main__':
    root=tk.Tk(); App(root); root.mainloop()
