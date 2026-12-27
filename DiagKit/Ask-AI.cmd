@echo off
chcp 65001 >nul
title DiagKit - AI 实时分析
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Ask-AI.ps1" %*
echo.
pause