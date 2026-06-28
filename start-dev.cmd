@echo off
set BUN_INSTALL=%USERPROFILE%\.bun
set PATH=%BUN_INSTALL%\bin;%PATH%
cd /d "%~dp0"
start "Next.js Dev Server" bun run dev
