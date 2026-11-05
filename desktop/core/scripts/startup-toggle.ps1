try {
  $key = $env:ENC_KEY
  if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force -ErrorAction Stop | Out-Null }
  $flag = if ($env:ENC_ENABLE -eq '1') { 2 } else { 3 }
  [byte[]]$bytes = @($flag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
  New-ItemProperty -LiteralPath $key -Name $env:ENC_NAME -PropertyType Binary -Value $bytes -Force -ErrorAction Stop | Out-Null
  'ok'
} catch {
  $_.Exception.Message
}
