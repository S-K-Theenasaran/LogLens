Set-Location $PSScriptRoot

$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$env:PYTHONPATH = Join-Path $PSScriptRoot "src"

if (-not (Test-Path $python)) {
    Write-Host "Python virtual environment not found." -ForegroundColor Red
    exit 1
}

Write-Host "Initializing LogLens..." -ForegroundColor Cyan

& $python -m loglens.storage.database

if ($LASTEXITCODE -ne 0) {
    Write-Host "Database initialization failed." -ForegroundColor Red
    exit 1
}

Write-Host "Starting RabbitMQ consumer..." -ForegroundColor Green

Start-Process -FilePath $python `
    -ArgumentList "-m loglens.messaging.consumer" `
    -WorkingDirectory $PSScriptRoot

Write-Host "Starting ML worker..." -ForegroundColor Green

Start-Process -FilePath $python `
    -ArgumentList "-m loglens.live_worker" `
    -WorkingDirectory $PSScriptRoot

Write-Host "Starting security worker..." -ForegroundColor Green

Start-Process -FilePath $python `
    -ArgumentList "-m loglens.security.worker" `
    -WorkingDirectory $PSScriptRoot

Write-Host "Starting Slack notification worker..." -ForegroundColor Green

Start-Process -FilePath $python `
    -ArgumentList "-m loglens.notifications.worker" `
    -WorkingDirectory $PSScriptRoot

Write-Host "Starting Streamlit dashboard..." -ForegroundColor Green

Start-Process -FilePath $python `
    -ArgumentList "-m streamlit run app.py" `
    -WorkingDirectory $PSScriptRoot

Write-Host "LogLens startup commands completed." -ForegroundColor Cyan
Write-Host "Dashboard: http://localhost:8501"