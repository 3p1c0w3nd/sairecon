@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

set "DOMAINS=%~dp0dominios.txt"

echo ============================================================
echo  SaiRecon - escaneo por lotes desde dominios.txt
echo ============================================================
echo.

if not exist "%DOMAINS%" (
    echo [ERROR] No existe:
    echo         %DOMAINS%
    echo.
    echo Crea el archivo con un dominio por linea, por ejemplo:
    echo   example.com
    echo   sub.example.com
    echo   *.example.com
    echo.
    pause
    exit /b 1
)

rem Quita el BOM UTF-8 si el archivo se guardo desde Notepad.
powershell -NoProfile -Command "$p='%DOMAINS%'; $b=[IO.File]::ReadAllBytes($p); if($b.Length -ge 3 -and $b[0] -eq 239 -and $b[1] -eq 187 -and $b[2] -eq 191){$c=[System.Text.Encoding]::UTF8.GetString($b,3,$b.Length-3); [IO.File]::WriteAllText($p,$c,(New-Object System.Text.UTF8Encoding -ArgumentList $false))}" >nul 2>nul

rem Prefiere el Python del proyecto; asi no hay que llamar a otro .bat.
set "SAIRECON_CMD="
set "SAIRECON_BATCH=0"
if exist "%~dp0.venv\Scripts\python.exe" (
    set "SAIRECON_CMD=%~dp0.venv\Scripts\python.exe -m sairecon.cli"
) else (
    where sairecon >nul 2>nul
    if not errorlevel 1 (
        set "SAIRECON_CMD=sairecon"
        set "SAIRECON_BATCH=1"
    ) else (
        echo [ERROR] No se encontro .venv\Scripts\python.exe ni sairecon
        echo         Instala con: sairecon install
        pause
        exit /b 1
    )
)

rem Cuenta dominios activos (ignora lineas vacias y comentarios con #).
set /a TOTAL=0
for /f "usebackq eol=# tokens=* delims=" %%D in ("%DOMAINS%") do set /a TOTAL+=1

if %TOTAL%==0 (
    echo [ERROR] dominios.txt no contiene dominios activos.
    echo         Agrega uno por linea y vuelve a ejecutar este .bat
    echo.
    pause
    exit /b 1
)

set "EXTRA_ARGS=%*"

echo Archivo:       %DOMAINS%
echo Dominios:      %TOTAL%
echo Opciones extra: %EXTRA_ARGS%
echo.
echo Se ejecutan de uno en uno, con rate limit global y outofscope.txt.
echo.

set /a N=0
for /f "usebackq eol=# tokens=* delims=" %%D in ("%DOMAINS%") do (
    set /a N+=1
    call :scan_one "%%D" !N! %TOTAL%
)

echo ============================================================
echo  [OK] Lote completado: %TOTAL% dominio(s)
echo ============================================================
echo.
pause
exit /b 0


:scan_one
set "DOMAIN=%~1"
set "IDX=%~2"
set "TOT=%~3"

echo ------------------------------------------------------------
echo [%IDX%/%TOT%] %DOMAIN%    %DATE% %TIME%
echo ------------------------------------------------------------
if "%SAIRECON_BATCH%"=="1" (
    call %SAIRECON_CMD% scan "%DOMAIN%" --yes %EXTRA_ARGS%
) else (
    %SAIRECON_CMD% scan "%DOMAIN%" --yes %EXTRA_ARGS%
)
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [X] %DOMAIN% termino con codigo %RC% ^(posible fuera de alcance o error^).
) else (
    echo.
    echo [+] %DOMAIN% completado.
)
echo.
exit /b 0
