#!/usr/bin/env bash
# Consommation d'une exécution gérée : durée, temps processeur de la machine, pic de mémoire au-dessus du repos.
cpu() { awk '/^cpu /{print $2+$3+$4+$7+$8}' /proc/stat; }; mem() { free -m | awk '/Mem/{print $3}'; }; here=$(cd "$(dirname "$0")" && pwd)
m0=$(mem) c0=$(cpu) s=$(date +%s%N); "$here/gere.sh" jouer "$1" "$2" "$3" '{"commit":"x","verrou":"y"}' > "$3.log" 2>&1 & q=$!; m=$m0
while kill -0 $q 2>/dev/null; do u=$(mem); [ "$u" -gt "$m" ] && m=$u; sleep .3; done; wait $q; echo "code $?, $(( ($(date +%s%N)-s)/1000000 )) ms, $(( ($(cpu)-c0) )) centièmes de s processeur, pic +$((m-m0)) Mio"
