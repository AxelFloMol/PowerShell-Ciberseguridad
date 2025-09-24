
$ModuloPath = "$PSScriptRoot\Modulos.psm1"

if (Test-Path $ModuloPath) {
    Import-Module $ModuloPath -Force
    Write-Host "Módulo cargado correctamente."
} else {
    Write-Error "No se encontró el módulo Modulos.psm1 en $PSScriptRoot"
    exit
}

# 1. Obtener eventos de seguridad últimos 3 días
Get-ForensicEvents -LogName Security -StartDate (Get-Date).AddDays(-3) -ExportPath ".\Seguridad.csv"

# 2. Correlacion de procesos y conexiones
Get-ProcessNetworkCorrelation

# 3. Investigar IPs remotas con AbuseIPDB
$ApiKey = "TU_API_KEY_AQUI"
Investigate-RemoteIPs -ApiKey $ApiKey -InputCSV ".\ProcesosConRed.csv" -OutputCSV ".\ReporteIPs.csv"
