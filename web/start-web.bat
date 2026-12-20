@echo off
chcp 65001 >nul

echo ========================================
echo  Запуск фронтенда Jarvis
echo ========================================
echo.

:: Путь к портативному Node.js (tools\node\node.exe)
set "NODE_DIR=%~dp0..\tools\node"

:: Проверка наличия портативного Node.js, иначе используем системный
if exist "%NODE_DIR%\node.exe" (
    set "PATH=%NODE_DIR%;%PATH%"
) else (
    where node >nul 2>nul
    if errorlevel 1 (
        echo [ОШИБКА] Node.js не найден ни в %NODE_DIR%, ни в PATH
        echo Скачайте ZIP с https://nodejs.org/dist/ и распакуйте в tools\node
        pause
        exit /b 1
    )
)

:: Проверка
echo Node.js версия:
node --version
echo.

:: Установка зависимостей (если нужно)
if not exist "node_modules" (
    echo Установка зависимостей (2-5 минут)...
    call npm install
    echo.
)

:: Запуск
echo Запуск фронтенда...
echo Откройте: http://localhost:3000
echo.
call npm run dev

pause
