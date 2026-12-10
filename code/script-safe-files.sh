#!/bin/bash

#chama a funcao de extraction-safe-files.py para cada arquivo da pasta safe-files (arquivos PE benignos)
#caminhos resolvidos a partir da pasta deste script, entao pode ser executado de qualquer lugar
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SAFE_DIR="$SCRIPT_DIR/../files/portable-executable-files/safe-files"

#entra na pasta e passa so o nome do arquivo: o LIEF nao abre caminhos com acento (ex.: "Conclusão")
cd "$SAFE_DIR" || exit 1

for i in *; do
  #ignora as saidas geradas pela propria extracao (.txt e .json)
  case "$i" in
    *.txt|*.json) continue ;;
  esac
  [ -f "$i" ] || continue
  py "$SCRIPT_DIR/extraction-safe-files.py" "$i"
done
