<div align="center">

# Ransomware Dataset

Características estáticas de arquivos PE para análise e classificação de ransomware.

<img src="https://img.shields.io/badge/Amostras-324-132036?style=flat-square" alt="324 amostras"/>
<img src="https://img.shields.io/badge/Fam%C3%ADlias-20-132036?style=flat-square" alt="20 famílias"/>
<img src="https://img.shields.io/badge/Caracter%C3%ADsticas-268-132036?style=flat-square" alt="268 características"/>

</div>

## Sobre

Repositório desenvolvido como parte do Trabalho de Conclusão de Curso em Ciência da Computação na Faculdade de Computação (FACOM) da Universidade Federal de Uberlândia (UFU). O conjunto contém características extraídas com LIEF; os executáveis de ransomware não estão incluídos.

## Estrutura do repositório

```text
.
├── code/
│   ├── extraction.py
│   ├── txt-to-json.py
│   ├── json-to-csv.py
│   ├── extraction-safe-files.py
│   └── script-safe-files.sh
└── files/
    ├── dataset.csv
    ├── ReferenceTable.xlsx
    ├── RansomwareFamiliesSummary.xlsx
    └── extracted-features-lief/
        └── <família>/
            ├── <md5>.txt
            └── <md5>.json
```

| Arquivo | Finalidade |
|---|---|
| `files/dataset.csv` | Dataset consolidado: uma linha por amostra, com identificadores, rótulo da família e características numéricas. |
| `files/ReferenceTable.xlsx` | Referência das amostras, com MD5, família, plataforma, fonte e resultado da extração. |
| `files/RansomwareFamiliesSummary.xlsx` | Resumo das amostras por família. |
| `files/extracted-features-lief/<família>/<md5>.txt` | Saída da extração do LIEF em texto. |
| `files/extracted-features-lief/<família>/<md5>.json` | Características estruturadas em JSON. |
| `code/extraction.py` | Extrai características de um arquivo PE e gera saídas `.txt` e `.json`. |
| `code/txt-to-json.py` | Converte saídas `.txt` antigas do LIEF para JSON. |
| `code/json-to-csv.py` | Gera o CSV a partir dos arquivos JSON. |
| `code/extraction-safe-files.py` | Extrai características de arquivos PE benignos. |
| `code/script-safe-files.sh` | Executa a extração em lote dos arquivos PE benignos. |

## Famílias no CSV

| Família | Amostras |
|---|---:|
| WannaCry | 54 |
| Xorist | 35 |
| Satan | 34 |
| Locky | 32 |
| Stop | 18 |
| GandCrab | 16 |
| Ryuk | 15 |
| Sodinokibi | 14 |
| HiddenTear | 13 |
| CryptoLocker | 12 |
| CryptoWall | 10 |
| Globeimposter | 10 |
| Shade | 10 |
| TeslaCrypt | 10 |
| Reveton | 9 |
| Sage | 8 |
| VegaLocker | 8 |
| Petya | 7 |
| SamSam | 6 |
| BadRabbit | 3 |
| **Total** | **324** |

O conjunto é desbalanceado: a quantidade de amostras varia de 3 a 54 por família. Foram coletados 338 arquivos `.txt`; em 14 casos a extração não gerou JSON — incluindo as quatro amostras de WipeLocker — e essas amostras não aparecem no CSV. A tabela de referência registra o resultado da extração.

## Reprodução do pipeline

Requisitos: Python 3 e LIEF (`pip install lief`).

```bash
# Extrai características de um arquivo PE
python code/extraction.py caminho/para/arquivo.exe

# Converte arquivos TXT antigos; pasta é opcional
python code/txt-to-json.py [pasta]

# Gera o CSV; pasta de entrada e arquivo de saída são opcionais
python code/json-to-csv.py [pasta_entrada] [arquivo_saida.csv]
```

Por padrão, os scripts de conversão usam `files/extracted-features-lief/` como entrada e `files/dataset.csv` como saída.

Os scripts `extraction-safe-files.py` e `script-safe-files.sh` são destinados a arquivos PE benignos. Eles esperam os arquivos em `files/portable-executable-files/safe-files/`, pasta que não está incluída neste repositório.

## Uso responsável

Este conjunto destina-se a pesquisa e educação em segurança da informação. Os rótulos foram atribuídos com base em informações de mecanismos antivírus e podem conter erros.

Não há executáveis maliciosos neste repositório. Caso obtenha as amostras originais para reproduzir a extração, trate-as como arquivos perigosos e use somente um ambiente isolado, sem acesso à rede ou pastas compartilhadas.
