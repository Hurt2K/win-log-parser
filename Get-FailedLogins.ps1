param(
    [int]$Threshold = 5,
    [int]$WindowMinutes = 10,
    [string]$ExportHtml = "report.html"
)

# 1. Получаем события 4625
$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 500 -ErrorAction SilentlyContinue

$rows = foreach ($e in $events) {
    $xml = [xml]$e.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) {
        $data[$d.Name] = $d.'#text'
    }
    [pscustomobject]@{
        Time        = $e.TimeCreated
        User        = $data['TargetUserName']
        IP          = $data['IpAddress']
        SubStatus   = $data['SubStatus']
        Workstation = $data['WorkstationName']
    }
}

if (-not $rows) {
    Write-Host "Событий 4625 не найдено."
    return
}

# 2. Сводка по IP
$byIp = $rows | Group-Object IP | Sort-Object Count -Descending

# 3. Поиск всплесков: >Threshold с одного IP за WindowMinutes минут
$suspicious = $rows | Group-Object IP | ForEach-Object {
    $sorted = $_.Group | Sort-Object Time
    for ($i = 0; $i -lt $sorted.Count; $i++) {
        $window = $sorted | Where-Object { $_.Time -ge $sorted[$i].Time -and $_.Time -le $sorted[$i].Time.AddMinutes($WindowMinutes) }
        if ($window.Count -gt $Threshold) {
            [pscustomobject]@{
                IP         = $_.Name
                WindowFrom = $sorted[$i].Time
                WindowTo   = $sorted[$i].Time.AddMinutes($WindowMinutes)
                Count      = $window.Count
            }
            break
        }
    }
} | Sort-Object Count -Descending

# 4. Вывод в консоль
Write-Host "=== Всего событий 4625: $($rows.Count) ==="
Write-Host "`n=== Топ IP по числу неудачных входов ==="
$byIp | Select-Object Name, Count | Format-Table -AutoSize

Write-Host "=== Подозрительные всплески ==="
if ($suspicious) { $suspicious | Format-Table -AutoSize } else { Write-Host "Не обнаружено." }

# 5. HTML-отчёт
$html = @"
<!DOCTYPE html>
<html lang="ru">
<head><meta charset="utf-8"><title>Отчёт по 4625</title>
<style>body{font-family:Arial}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px}</style>
</head>
<body>
<h1>Неудачные входы (Event ID 4625)</h1>
<p>Всего событий: $($rows.Count)</p>
<h2>Топ IP</h2>
<table><tr><th>IP</th><th>Количество</th></tr>
$($byIp | ForEach-Object { "<tr><td>$($_.Name)</td><td>$($_.Count)</td></tr>" })
</table>
<h2>Подозрительные всплески</h2>
<table><tr><th>IP</th><th>С</th><th>По</th><th>Событий</th></tr>
$($suspicious | ForEach-Object { "<tr><td>$($_.IP)</td><td>$($_.WindowFrom)</td><td>$($_.WindowTo)</td><td>$($_.Count)</td></tr>" })
</table>
</body></html>
"@
$html | Out-File -FilePath $ExportHtml -Encoding UTF8
Write-Host "`nHTML-отчёт сохранён: $ExportHtml"