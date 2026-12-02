# Escribe /etc/lowtide/latido.env (600 root) en vm-lowtide con las 2 URL de ping de healthchecks.io (RC-260).
# Lo corre quien administra Azure, después de infra/vm/operacion_vm.sh (que instala el timer). Pide cada URL sin
# mostrarla y nunca la imprime.
#
# Uso (PowerShell):
#   1. En healthchecks.io, en cada check ('lowtide-disco' y 'lowtide-api'), copia la Ping URL (https://hc-ping.com/<uuid>).
#   2. Desde la raíz de BackKL: powershell -ExecutionPolicy Bypass -File infra\vm\poner_latido_urls_vm.ps1
#   3. Pega cada URL cuando la pida.
param(
    [string]$Grupo = 'rg-lowtide',
    [string]$Vm = 'vm-lowtide'
)
$ErrorActionPreference = 'Stop'

function Leer-Url([string]$nombre) {
    $s = Read-Host "Ping URL del check $nombre (no se muestra)" -AsSecureString
    $u = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)).Trim()
    if ($u -notmatch '^https://hc-ping\.com/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
        throw "Lo pegado para $nombre no es una Ping URL de healthchecks.io (https://hc-ping.com/<uuid>)."
    }
    return $u
}
$disco = Leer-Url 'lowtide-disco'
$api = Leer-Url 'lowtide-api'
if ($disco -eq $api) { throw 'Las dos URL son iguales. Cada check tiene la suya.' }
Write-Host 'URL leidas (no se imprimen).'

$contenido = "HC_DISCO_URL=$disco`nHC_API_URL=$api`nUMBRAL_DISCO=80`n"
$b64 = [Convert]::ToBase64String((New-Object System.Text.UTF8Encoding($false)).GetBytes($contenido))
$remoto = @'
#!/bin/bash
set -euo pipefail
trap 'rm -f -- "$0"' EXIT
install -d -m 700 -o root -g root /etc/lowtide
umask 077
printf '%s' '__B64__' | base64 -d > /etc/lowtide/latido.env.tmp
chmod 600 /etc/lowtide/latido.env.tmp; chown root:root /etc/lowtide/latido.env.tmp
mv -f /etc/lowtide/latido.env.tmp /etc/lowtide/latido.env
echo "Escrito /etc/lowtide/latido.env: $(stat -c '%a %U:%G' /etc/lowtide/latido.env), $(grep -c '^HC_' /etc/lowtide/latido.env) URL"
systemctl start lowtide-latido.service
journalctl -u lowtide-latido.service -n 2 --no-pager -o cat
echo LOWTIDE_URLS_PUESTAS
'@
$remoto = $remoto.Replace('__B64__', $b64) -replace "`r`n", "`n"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('lowtide_latido_' + [guid]::NewGuid().ToString('N') + '.sh')
try {
    [System.IO.File]::WriteAllText($tmp, $remoto, (New-Object System.Text.UTF8Encoding($false)))
    $salida = az vm run-command invoke -g $Grupo -n $Vm --command-id RunShellScript --scripts "@$tmp" --query 'value[0].message' -o tsv
    if ($LASTEXITCODE -ne 0) { throw 'az vm run-command fallo.' }
} finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
}
$salida = ($salida | Out-String)
$salida
if ($salida -notmatch 'LOWTIDE_URLS_PUESTAS') { Write-Host 'No se confirmo el cambio en la VM.' -ForegroundColor Red; exit 1 }
Write-Host 'URL puestas en la VM. En healthchecks.io los 2 checks deben pasar a verde (up).' -ForegroundColor Green
