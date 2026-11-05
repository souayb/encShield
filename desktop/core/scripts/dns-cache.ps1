$entries = @(Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Type -eq 1 -or $_.Type -eq 28 } | ForEach-Object {
  [pscustomobject]@{ name = [string]$_.Entry; ip = [string]$_.Data }
})
ConvertTo-Json -InputObject $entries -Compress
