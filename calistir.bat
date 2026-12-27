@echo off
cd /d "%~dp0"
python -m pip install -r requirements.txt
if errorlevel 1 goto hata
if exist ayarlar.ini goto baslat
python kurulum.py
if errorlevel 1 goto hata
:baslat
python main.py
if errorlevel 1 goto hata
exit /b 0
:hata
echo.
echo Bir hata olustu. Yukaridaki mesaja bakin.
pause
