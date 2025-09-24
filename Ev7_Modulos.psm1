function Get-ForensicEvents {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Security", "System", "Application")]
        [string]$LogName,

        [datetime]$StartDate = (Get-Date).AddDays(-7),
        [datetime]$EndDate   = (Get-Date),
        [string]$ExportPath  = ".\Eventos.csv"
    )

    $ids = 4624,4625,4720,4726,1102

    $events = Get-WinEvent -FilterHashtable @{
        LogName   = $LogName
        StartTime = $StartDate
        EndTime   = $EndDate
        Id        = $ids
    }

    $filtered = $events | Select-Object TimeCreated, Id, LevelDisplayName, Message
    $filtered | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8

    Write-Host "Exportados $($filtered.Count) eventos en $ExportPath"

    $sospechosos = $filtered | Where-Object {
        $_.Id -in 4625,1102,4720,4726
    }

    if ($sospechosos) {
        Write-Host "`n--- Eventos Sospechosos ---"
        $sospechosos | Format-Table -AutoSize
    } else {
        Write-Host "No se detectaron eventos sospechosos en el rango dado."
    }
}

function Get-ProcessNetworkCorrelation {
    Write-Host "=== Procesos activos con conexiones de red ==="

    $processes   = Get-Process | Select-Object Id, ProcessName, Path
    $connections = Get-NetTCPConnection | Select-Object OwningProcess, LocalAddress, LocalPort, RemoteAddress, RemotePort, State

    $correlated = foreach ($conn in $connections) {
        $proc = $processes | Where-Object { $_.Id -eq $conn.OwningProcess }
        if ($proc) {
            $firma = "Desconocida"
            if ($proc.Path) {
                $sig   = Get-AuthenticodeSignature $proc.Path
                $firma = $sig.Status
            }

            [PSCustomObject]@{
                PID          = $proc.Id
                Proceso      = $proc.ProcessName
                Ruta         = $proc.Path
                Local        = "$($conn.LocalAddress):$($conn.LocalPort)"
                Remoto       = "$($conn.RemoteAddress):$($conn.RemotePort)"
                Estado       = $conn.State
                FirmaDigital = $firma
            }
        }
    }

    $correlated | Export-Csv ".\ProcesosConRed.csv" -NoTypeInformation -Encoding UTF8

    $sospechosos = $correlated | Where-Object {
        ($_.FirmaDigital -ne "Valid") -or
        ($_.Ruta -notlike "C:\Windows\*" -and $_.Ruta -notlike "C:\Program Files*")
    }

    if ($sospechosos) {
        Write-Host "`n=== Posibles procesos sospechosos detectados ==="
        $sospechosos | Format-Table PID, Proceso, Ruta, FirmaDigital, Remoto, Estado -AutoSize
    } else {
        Write-Host "`nNo se detectaron procesos sospechosos claros."
    }
}

function Investigate-RemoteIPs {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [string]$InputCSV  = ".\ProcesosConRed.csv",
        [string]$OutputCSV = ".\ReporteIPs.csv"
    )

    $IPs = Import-Csv $InputCSV | Select-Object -ExpandProperty Remoto
    $IPs = $IPs | ForEach-Object { ($_ -split ":")[0] } | Sort-Object -Unique
    Write-Host "Se encontraron $($IPs.Count) IPs únicas."

    $Reporte = @()

    foreach ($ip in $IPs) {
        Write-Host "Consultando IP: $ip ..."
        
        $uri     = "https://api.abuseipdb.com/api/v2/check?ip=$ip&maxAgeInDays=90"
        $headers = @{ "Key" = $ApiKey; "Accept" = "application/json" }

        $respuesta = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get
        $data      = $respuesta.data

        $obj = [PSCustomObject]@{
            IP               = $ip
            AbusosReportados = $data.totalReports
            Riesgo           = $data.abuseConfidenceScore
            Country          = $data.countryCode
            ISP              = $data.isp
        }

        $Reporte += $obj
    }

    $Reporte | Export-Csv $OutputCSV -NoTypeInformation -Encoding UTF8
    Write-Host "`nReporte generado en $OutputCSV"

    $AltoRiesgo = $Reporte | Where-Object { $_.Riesgo -ge 75 }
    if ($AltoRiesgo.Count -gt 0) {
        Write-Host "`n=== IPs de alto riesgo (Riesgo >= 75) ==="
        $AltoRiesgo | Format-Table IP, AbusosReportados, Riesgo, Country, ISP -AutoSize
    } else {
        Write-Host "No se detectaron IPs de alto riesgo."
    }
}
