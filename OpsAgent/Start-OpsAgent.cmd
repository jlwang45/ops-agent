@echo off
chcp 65001 >nul
title OpsAgent - 运维 AI 代理
cd /d "%~dp0"
where python >nul 2>nul
if %errorlevel%==0 (
  set PY=python
) else (
  where py >nul 2>nul
  if %errorlevel%==0 (set PY=py) else (echo 未找到 Python，请先安装 Python 3.10+ & pause & exit /b 1)
)
start "" http://127.0.0.1:8765
%PY% server.py 8765
pause