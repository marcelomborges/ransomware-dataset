#!/usr/bin/python3

import csv
import sys

#Chamada do programa: python3 remove-duplicates.py dataset.csv duplicates.csv
#Remove do dataset as amostras com vetor de caracteristicas identico ao de outra amostra,
#mantendo apenas a primeira ocorrencia de cada vetor. As amostras removidas sao
#registradas no segundo arquivo, junto com a amostra mantida no lugar delas.
if(len(sys.argv) != 3):
    print("Uso: python3 remove-duplicates.py dataset.csv duplicates.csv")
    exit()

#leitura do dataset
file1 = open(sys.argv[1], "r", newline="")
reader = csv.reader(file1)
header = next(reader)
rows = list(reader)
file1.close()

#as duas primeiras colunas sao md5 e family; o restante sao as caracteristicas
vistos = {}
unicos = []
duplicados = []
for row in rows:
    vetor = tuple(row[2:])
    if(vetor in vistos):
        duplicados.append([row[0], row[1], vistos[vetor][0], vistos[vetor][1]])
    else:
        vistos[vetor] = (row[0], row[1])
        unicos.append(row)

#guarda o dataset sem as linhas repetidas
file2 = open(sys.argv[1], "w", newline="")
writer = csv.writer(file2)
writer.writerow(header)
writer.writerows(unicos)
file2.close()

#guarda a lista de amostras removidas
file3 = open(sys.argv[2], "w", newline="")
writer = csv.writer(file3)
writer.writerow(["md5", "family", "kept_md5", "kept_family"])
writer.writerows(duplicados)
file3.close()

print("Amostras mantidas: " + str(len(unicos)) + " | removidas: " + str(len(duplicados)))
