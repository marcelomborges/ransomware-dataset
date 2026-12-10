#!/usr/bin/python3

#Versao do extraction.py para os arquivos da pasta safe-files (arquivos PE benignos).
#Mesma extracao do original, com ajustes para o LIEF 1.0 e nome de saida trocando a extensao.
#Chamada do programa: py extraction-safe-files.py arquivoPE

import sys
import os
import lief
import json

if(len(sys.argv) > 1):

    #realizar a extracao das caracteristicas
    binaryFile = lief.parse(sys.argv[1])

    #caso resultado seja None, ocorreu um erro na extracao
    if(binaryFile is None):
        print("Erro na extracao das features do arquivo: " + sys.argv[1])
        exit()

    #conversao do resultado da extracao para JSON
    jsonFile = lief.to_json(binaryFile)
    jsonObject = json.loads(jsonFile)
    jsonFormatted = json.dumps(jsonObject, indent=2)

    #mesmo nome do arquivo de entrada, trocando apenas a extensao (ex.: ChromeSetup.exe -> ChromeSetup.txt / ChromeSetup.json)
    baseName = os.path.splitext(sys.argv[1])[0]

    #guarda as informacoes originais da extracao em um arquivo .txt
    file1 = open(baseName + ".txt", "w", encoding="utf-8")
    print(binaryFile, file=file1)
    file1.close()

    #guarda as informacoes convertidas em JSON em um arquivo .json
    file2 = open(baseName + ".json", "w", encoding="utf-8")
    print(jsonFormatted, file=file2)
    file2.close()
else:
    #caso nao seja passado o nome do arquivo PE na chamada
    print("Insira o nome do arquivo para extracao das features")
