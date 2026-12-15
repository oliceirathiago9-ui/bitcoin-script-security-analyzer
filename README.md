# Bitcoin Script Security Analyzer

Aplicativo educacional de **auditoria passiva de transações Bitcoin**, desenvolvido em Python com Tkinter e consultas públicas à API do [mempool.space](https://mempool.space/).

**Versão:** 6.1 | **Plataforma testada pelo autor:** Windows 11 | **Idioma da interface:** português

## Funcionalidades

- Consulta de blocos, transações por TXID e histórico confirmado de endereços (com limite configurável).
- Suporte à Mainnet e Testnet4.
- Classificação estrutural de scripts P2WPKH, P2WSH, P2PKH, P2SH, Taproot, OP_RETURN e outros.
- Destaque para formatos SegWit incomuns.
- Consulta pública do status de UTXOs (gastos ou não gastos conforme a API).
- Gráficos de distribuição, filtros, modo escuro e detalhes dos registros.
- Exportação CSV e relatório HTML, imprimível como PDF pelo navegador.

## Captura de tela

Adicione uma imagem do aplicativo em `docs/screenshot.png` e descomente a linha abaixo:

<img width="4032" height="220" alt="image" src="https://github.com/user-attachments/assets/3905b8fa-c2e0-4367-bd2a-fd74fc8f792f" />


## Instalação e execução

Requisitos: Windows 11, Python 3.9 ou superior com Tkinter, `curl.exe` e conexão HTTPS com mempool.space.

```powershell
py Scanner_Bitcoin_6_1.py
```

O programa usa `curl.exe` para realizar as consultas HTTPS, pois essa abordagem funcionou no ambiente de desenvolvimento utilizado.

### Gerar executável Windows

Coloque `Scanner_Bitcoin_6_1.py` e `Gerar_EXE_Windows.bat` na mesma pasta e execute o `.bat` em um computador Windows autorizado. O script instala o PyInstaller e gera:

```text
dist/BitcoinScriptAnalyzer.exe
```

O executável não é fornecido neste repositório por padrão. Gere-o localmente, de preferência em um ambiente de desenvolvimento pessoal.

## Exemplo de análise

Para reproduzir a análise do incidente de scripts SegWit v1 com comprimento incomum:

1. Rede: **Mainnet**.
2. Modo: **Bloco**.
3. Altura: **979794**.
4. Limite: **25**.
5. Clique em **Analisar**.

Resultado observado: 2 transações, 5 entradas com alertas estruturais e 2 saídas P2WPKH. O alerta não é uma conclusão jurídica ou prova isolada de explorabilidade.

## Segurança e limitações

- Ferramenta **somente leitura**: não solicita chaves privadas, não assina e não transmite transações.
- A classificação é estrutural; não substitui a validação completa das regras de consenso.
- Uma saída incomum ou não gasta **não é uma autorização** para movimentar recursos de terceiros.
- Consultas por endereço usam transações confirmadas retornadas pela API, limitadas ao número selecionado; não representam necessariamente o histórico completo.
- Status de UTXO reflete a visão da API no momento da consulta.
- Depende da disponibilidade e dos limites da API pública do mempool.space.

## Estrutura sugerida

```text
bitcoin-script-security-analyzer/
├── Scanner_Bitcoin_6_1.py
├── Gerar_EXE_Windows.bat
├── README.md
├── LICENSE
├── .gitignore
└── docs/
    └── screenshot.png   # adicionar manualmente
```

## Autor

Thiago Aparecido de Oliveira

Projeto de estudos e portfólio em Segurança da Informação.

## Licença

MIT. Consulte `LICENSE`.
