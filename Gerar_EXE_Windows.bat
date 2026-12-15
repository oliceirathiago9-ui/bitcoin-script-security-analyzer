@echo off
setlocal
cd /d "%~dp0"
echo Instalando PyInstaller no Python padrao...
py -m pip install --upgrade pyinstaller
if errorlevel 1 goto erro
echo Gerando executavel Windows...
py -m PyInstaller --noconfirm --clean --onefile --windowed --name BitcoinScriptAnalyzer Scanner_Bitcoin_6_1.py
if errorlevel 1 goto erro
echo.
echo PRONTO: dist\BitcoinScriptAnalyzer.exe
pause
exit /b 0
:erro
echo Falha. Verifique Python, pip e permissao de instalacao.
pause
exit /b 1
