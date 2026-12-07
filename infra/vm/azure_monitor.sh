#!/bin/bash
# Alerta de Azure Monitor por disco al 80 % en vm-lowtide (RC-260, fila 8.16) y revisión del NSG (fila 8.20).
# Se corre desde una PC con `az login` en la suscripción de la VM (Git Bash o Linux), desde la raíz de BackKL:
#
#   bash infra/vm/azure_monitor.sh            # crea lo que falte y revisa
#   bash infra/vm/azure_monitor.sh --revisar  # solo revisa
#
# Recursos (todos en el grupo de la VM; si ya existen, no se cambian):
# - law-lowtide: Log Analytics, retención 30 días. El contador de disco son unos 10 MB al mes, dentro de los 5 GB
#   gratis.
# - dcr-lowtide-disco: regla de recolección que manda 'Logical Disk(*)\% Used Space' cada 60 s a law-lowtide.
# - AzureMonitorLinuxAgent en la VM y la asociación de la regla con la VM. Sin las dos no llegan datos.
# - ag-operacion: grupo de acciones con el correo de CORREO_ALERTAS, o el de la cuenta de `az` si no se pone.
# - alr-disco-80: alerta de logs, promedio de '% Used Space' de '/' mayor que 80 en 5 min, revisada cada 5 min,
#   severidad 2, a ag-operacion (unos 1.50 USD al mes).
# La métrica de plataforma de Azure no trae el % usado del disco del sistema, por eso el agente.
# Sin datos la alerta no dispara: el latido de healthchecks.io (infra/vm/lowtide-latido.sh) cubre ese caso.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # en Git Bash, los id /subscriptions/... no se convierten en rutas de Windows

GRUPO=${GRUPO:-rg-lowtide}
VM=${VM:-vm-lowtide}
LAW=law-lowtide
DCR=dcr-lowtide-disco
AG=ag-operacion
ALERTA=alr-disco-80
revisar=0
[ "${1:-}" = --revisar ] && revisar=1
problemas=0
falta() { echo "FALTA: $*"; problemas=$((problemas + 1)); }
existe() { "$@" >/dev/null 2>&1; }

vm_id=$(az vm show -g "$GRUPO" -n "$VM" --query id -o tsv | tr -d '\r')
ubicacion=$(az vm show -g "$GRUPO" -n "$VM" --query location -o tsv | tr -d '\r')

echo "== Log Analytics ($LAW)"
if ! existe az monitor log-analytics workspace show -g "$GRUPO" -n "$LAW"; then
  if [ $revisar = 1 ]; then falta "$LAW"; else
    az monitor log-analytics workspace create -g "$GRUPO" -n "$LAW" -l "$ubicacion" --retention-time 30 -o none; fi
fi
law_id=$(az monitor log-analytics workspace show -g "$GRUPO" -n "$LAW" --query id -o tsv 2>/dev/null | tr -d '\r' || true)

echo "== Regla de recolección ($DCR)"
if ! existe az monitor data-collection rule show -g "$GRUPO" -n "$DCR"; then
  if [ $revisar = 1 ]; then falta "$DCR"; else
    regla=$(mktemp)
    trap 'rm -f "$regla"' EXIT
    cat > "$regla" <<JSON
{
  "location": "$ubicacion",
  "properties": {
    "dataSources": {"performanceCounters": [{"name": "discoUsado", "streams": ["Microsoft-Perf"],
      "samplingFrequencyInSeconds": 60, "counterSpecifiers": ["Logical Disk(*)\\\\% Used Space"]}]},
    "destinations": {"logAnalytics": [{"name": "lawLowtide", "workspaceResourceId": "$law_id"}]},
    "dataFlows": [{"streams": ["Microsoft-Perf"], "destinations": ["lawLowtide"]}]
  }
}
JSON
    az monitor data-collection rule create -g "$GRUPO" -n "$DCR" -l "$ubicacion" --rule-file "$regla" -o none
  fi
fi
dcr_id=$(az monitor data-collection rule show -g "$GRUPO" -n "$DCR" --query id -o tsv 2>/dev/null | tr -d '\r' || true)

echo "== Agente en la VM (AzureMonitorLinuxAgent)"
if ! existe az vm extension show -g "$GRUPO" --vm-name "$VM" -n AzureMonitorLinuxAgent; then
  if [ $revisar = 1 ]; then falta 'AzureMonitorLinuxAgent en la VM'; else
    az vm extension set -g "$GRUPO" --vm-name "$VM" -n AzureMonitorLinuxAgent --publisher Microsoft.Azure.Monitor \
      --enable-auto-upgrade true -o none; fi
fi
az vm extension show -g "$GRUPO" --vm-name "$VM" -n AzureMonitorLinuxAgent \
  --query '{estado:provisioningState,version:typeHandlerVersion,auto:enableAutomaticUpgrade}' -o tsv 2>/dev/null || true

echo "== Asociación de $DCR con la VM"
asociada=$(az monitor data-collection rule association list --resource "$vm_id" \
  --query "[?dataCollectionRuleId && ends_with(to_string(dataCollectionRuleId), '/$DCR')] | length(@)" -o tsv 2>/dev/null | tr -d '\r' || echo 0)
if [ "${asociada:-0}" = 0 ]; then
  if [ $revisar = 1 ]; then falta "asociación de $DCR con $VM"; else
    az monitor data-collection rule association create -n "dcra-$VM-disco" --resource "$vm_id" --rule-id "$dcr_id" -o none; fi
fi

echo "== Grupo de acciones ($AG)"
if ! existe az monitor action-group show -g "$GRUPO" -n "$AG"; then
  if [ $revisar = 1 ]; then falta "$AG"; else
    correo=${CORREO_ALERTAS:-$(az account show --query user.name -o tsv | tr -d '\r')}
    az monitor action-group create -g "$GRUPO" -n "$AG" --short-name operacion \
      --action email operacion "$correo" -o none
  fi
fi
az monitor action-group show -g "$GRUPO" -n "$AG" --query '{activo:enabled,correos:length(emailReceivers)}' -o tsv 2>/dev/null || true

echo "== Alerta ($ALERTA)"
if ! existe az monitor scheduled-query show -g "$GRUPO" -n "$ALERTA"; then
  if [ $revisar = 1 ]; then falta "$ALERTA"; else
    ag_id=$(az monitor action-group show -g "$GRUPO" -n "$AG" --query id -o tsv | tr -d '\r')
    az monitor scheduled-query create -g "$GRUPO" -n "$ALERTA" --scopes "$law_id" \
      --description 'Disco / de vm-lowtide al 80 % o más (RC-260)' \
      --condition "avg CounterValue from 'Disco' > 80" \
      --condition-query Disco="Perf | where ObjectName == 'Logical Disk' and CounterName == '% Used Space' and InstanceName == '/'" \
      --evaluation-frequency 5m --window-size 5m --severity 2 --action-groups "$ag_id" -o none
  fi
fi
az monitor scheduled-query show -g "$GRUPO" -n "$ALERTA" \
  --query '{activa:enabled,umbral:criteria.allOf[0].threshold,cada:evaluationFrequency,ventana:windowSize,severidad:severity}' -o tsv 2>/dev/null || true

echo '== Datos que llegan (último dato de disco de /, puede tardar hasta 15 min tras instalar el agente)'
if [ -n "$law_id" ]; then
  cliente=$(az monitor log-analytics workspace show --ids "$law_id" --query customerId -o tsv | tr -d '\r')
  az monitor log-analytics query -w "$cliente" --analytics-query \
    "Perf | where CounterName == '% Used Space' and InstanceName == '/' | summarize arg_max(TimeGenerated, CounterValue) by Computer" \
    -o table 2>/dev/null || echo '(la consulta necesita la extensión log-analytics de az o aún no hay datos)'
fi

echo '== NSG de la VM (8.20): reglas de entrada propias'
py=$(command -v python3 || command -v python)
nsgs=$( { az network nic list -g "$GRUPO" --query "[?virtualMachine.id=='$vm_id'].networkSecurityGroup.id" -o tsv
          for s in $(az network nic list -g "$GRUPO" --query "[?virtualMachine.id=='$vm_id'].ipConfigurations[].subnet.id" -o tsv | tr -d '\r'); do
            az network vnet subnet show --ids "$s" --query networkSecurityGroup.id -o tsv; done; } | tr -d '\r' | grep . | sort -u || true)
[ -n "$nsgs" ] || falta 'la VM no tiene NSG en la NIC ni en la subred'
for n in $nsgs; do
  echo "NSG $(basename "$n"):"
  az network nsg show --ids "$n" --query securityRules -o json | "$py" -c '
import json, sys
reglas = [r for r in json.load(sys.stdin) if r.get("direction") == "Inbound" and r.get("access") == "Allow"]
if not reglas:
    print("  Sin reglas de entrada propias: solo las de Azure (AllowVnetInBound, AllowAzureLoadBalancerInBound y DenyAllInBound).")
mal = 0
for r in reglas:
    puertos = r.get("destinationPortRanges") or [r.get("destinationPortRange")]
    origen = r.get("sourceAddressPrefixes") or [r.get("sourceAddressPrefix")]
    print("  %s prioridad %s puertos %s desde %s" % (r["name"], r["priority"], ",".join(puertos), ",".join(origen)))
    if puertos != ["22"] or any(o in ("*", "Internet", "0.0.0.0/0", "Any") or "/" in o and not o.endswith("/32") for o in origen):
        print("  FALTA: la regla %s abre algo más que SSH a una sola IP" % r["name"]); mal += 1
sys.exit(1 if mal else 0)
' || problemas=$((problemas + 1))
done

echo "== Resultado: $problemas pendientes"
[ $problemas = 0 ] && echo LOWTIDE_AZURE_MONITOR_OK
exit $(( problemas > 0 ))
