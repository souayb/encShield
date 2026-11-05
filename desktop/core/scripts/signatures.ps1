$results = @($env:ENC_PATHS -split '\|' | Where-Object { $_ } | ForEach-Object {
  $sig = Get-AuthenticodeSignature -LiteralPath $_
  $signer = $null
  if ($sig.SignerCertificate) { $signer = ($sig.SignerCertificate.Subject -replace '^CN=(?:"([^"]+)"|([^,]+)).*$', '$1$2') }
  [pscustomobject]@{ path = $_; status = [string]$sig.Status; signer = $signer }
})
ConvertTo-Json -InputObject $results -Compress
