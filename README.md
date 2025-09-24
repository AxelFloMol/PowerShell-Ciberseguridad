# PowerShell-Ciberseguridad
🧠¿Que hace el script Ev7?
🕵️‍♂️ 1. Get-ForensicEvents: Análisis de eventos del visor de eventos
¿Qué hace?
Extrae eventos específicos del registro de eventos de Windows (Security, System o Application).

Filtra por IDs relevantes para auditoría y seguridad:

4624: Inicio de sesión exitoso

4625: Intento de inicio de sesión fallido

4720: Creación de cuenta de usuario

4726: Eliminación de cuenta de usuario

1102: Limpieza del registro de eventos

¿Cómo funciona?
Usa Get-WinEvent para obtener eventos entre dos fechas.

Exporta los eventos a un archivo CSV.

Identifica eventos sospechosos (IDs 4625, 1102, 4720, 4726) y los muestra en consola.

🌐 2. Get-ProcessNetworkCorrelation: Correlación entre procesos y conexiones de red
¿Qué hace?
Lista procesos activos y sus conexiones TCP.

Verifica la firma digital de cada proceso para validar su origen.

Exporta los datos a un archivo CSV.

¿Cómo funciona?
Usa Get-Process y Get-NetTCPConnection para obtener procesos y conexiones.

Correlaciona cada conexión con su proceso correspondiente.

Verifica la firma digital con Get-AuthenticodeSignature.

Marca como sospechosos los procesos que:

No tienen firma válida.

No están ubicados en rutas típicas como C:\Windows o C:\Program Files.

🌍 3. Investigate-RemoteIPs: Consulta de reputación de IPs remotas
¿Qué hace?
Analiza las IPs remotas de las conexiones de red.

Consulta la reputación de cada IP en AbuseIPDB.

Exporta los resultados a un archivo CSV.

Muestra las IPs con alto riesgo (score ≥ 75).

¿Cómo funciona?
Extrae las IPs del archivo generado por la función anterior.

Usa Invoke-RestMethod para consultar la API de AbuseIPDB.

Recoge datos como:

Número de reportes

Score de riesgo

País

ISP

Filtra y muestra IPs con alto riesgo.

🧩 Módulo externo
El script intenta importar un módulo adicional llamado Modulos.psm1 desde el mismo directorio.

Si no lo encuentra, lanza un error y termina la ejecución.

🧪 Ejecución final
Al final del script se ejecutan las tres funciones principales:

Se obtienen eventos de seguridad de los últimos 3 días.

Se correlacionan procesos con conexiones de red.

Se investiga la reputación de las IPs remotas

🧠 ¿Qué hace el script Ev6?
Este script en PowerShell tiene como objetivo identificar procesos que están consumiendo más de 100 MB de memoria RAM y guardar esa información en un archivo de texto.

🧩 Desglose línea por línea
powershell
$a1 = 'C:\users\Axel\desktop\servicios.txt'
Define una variable $a1 con la ruta donde se guardará el resultado.

powershell
Get-Process
Obtiene todos los procesos que se están ejecutando en el sistema.

powershell
; Where-Object WorkingSet -GT 100MB
Filtra los procesos cuya propiedad WorkingSet (uso de memoria en bytes) sea mayor a 100 MB.

⚠️ Nota técnica: Esta línea tiene un error de sintaxis. El punto y coma (;) no conecta correctamente los comandos en PowerShell. Debería usarse un pipe (|) para encadenar comandos.

powershell
> $a1
Redirige la salida al archivo definido en $a1, guardando los datos en servicios.txt.

📁 Resultado
El archivo servicios.txt
