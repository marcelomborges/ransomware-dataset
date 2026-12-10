#!/usr/bin/python3

import sys
import lief
import json

#Chamada do programa: python3 extraction.py arquivoPE_ransomware
if(sys.argv[1] != None):
    
    #realizar a extracao das caracteristicas
    binaryFile = lief.parse(sys.argv[1])

    #caso resultado seja None, ocorreu um erro na extracao
    if(binaryFile == None):
        print("Erro na extracao das features do arquivo: " + sys.argv[1])
        exit()

    #conversao do resultado da extracao para JSON
    jsonFile = lief.to_json(binaryFile)
    jsonObject = json.loads(jsonFile)
    jsonFormatted = json.dumps(jsonObject, indent=2)

    #guarda as informacoes originais da extracao em um arquivo .txt 
    file1 = open(sys.argv[1] + ".txt", "w")
    print(binaryFile, file=file1)
    file1.close()
    
     #guarda as informacoes convertidas em JSON em um arquivo .json 
    file2 = open(sys.argv[1] + ".json", "w")
    print(jsonFormatted, file=file2)
    file2.close()
else:
    #caso nao exista o sys.argv[1] que eh o nome do arquivo PE (arquivoPE_ransomware da chamada)
    print("Insira o nome do arquivo para extracao das features")