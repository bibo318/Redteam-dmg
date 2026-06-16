@echo off
title redteam-dmg dashboard
cd /d "%~dp0dashboard"
echo.
echo  =[=^..^=]=  redteam-dmg
echo  Dang khoi dong dashboard...
echo  Truy cap: http://127.0.0.1:5001
echo.
python -c "import sys; sys.path.insert(0,'.'); import app; app.app.run(host='127.0.0.1', port=5001, debug=False, use_reloader=False)"
pause
