<div align="center">

# 🔐 Ransomware Dataset

**Conjunto de dados para análise estática de ransomwares, com características de arquivos PE (Windows) extraídas com a biblioteca [LIEF](https://lief.re/)**

![Amostras](https://img.shields.io/badge/amostras-324-blue)
![Famílias](https://img.shields.io/badge/famílias-20-purple)
![Features](https://img.shields.io/badge/features-268-green)
![Formato](https://img.shields.io/badge/formato-CSV%20%7C%20JSON-orange)
![Plataforma](https://img.shields.io/badge/plataforma-Windows%20PE-lightgrey)

</div>

---

## 📌 Sobre

Este repositório disponibiliza um conjunto de dados de **amostras reais de ransomware**, rotuladas por família, para pesquisas em **detecção e classificação de malware por análise estática**. Ele foi construído no Trabalho de Conclusão de Curso em Ciência da Computação na Faculdade de Computação (FACOM) da Universidade Federal de Uberlândia (UFU).

O conjunto é oferecido em três níveis:

| Nível | Arquivo | Para que serve |
|---|---|---|
| 🧾 Bruto | `files/extracted-features-lief/<Família>/<md5>.txt` | Saída original do LIEF, como texto |
| 🧩 Estruturado | `files/extracted-features-lief/<Família>/<md5>.json` | A mesma informação em JSON, no esquema de `lief.to_json` |
| 📊 Pronto para ML | `files/dataset.csv` | Uma linha por amostra, 268 features numéricas e o rótulo da família |

> [!IMPORTANT]
> **Nenhum executável malicioso está neste repositório.** Só são distribuídas características extraídas dos arquivos. Cada amostra é identificada pelo seu hash **MD5**, que pode ser usado para obter o binário original em repositórios como o [VirusShare](https://virusshare.com/) (acesso mediante solicitação).

---

## 📂 Estrutura do repositório

```
ransomware-dataset/
├── code/
│   ├── extraction.py               # extrai as características de um PE com o LIEF (.txt + .json)
│   ├── txt-to-json.py              # converte os .txt do LIEF 0.11 para o esquema JSON do lief.to_json
│   ├── json-to-csv.py              # gera o dataset.csv a partir dos .json
│   ├── extraction-safe-files.py    # extração para arquivos PE benignos (LIEF 1.0)
│   └── script-safe-files.sh        # roda a extração em lote nos arquivos benignos
└── files/
    ├── dataset.csv                 # 324 amostras × 270 colunas
    ├── ReferenceTable.xlsx         # tabela de referência: MD5, família, plataforma, fonte, sucesso no LIEF
    ├── RansomwareFamiliesSummary.xlsx  # resumo de amostras por família
    └── extracted-features-lief/
        └── <Família>/<md5>.txt|.json
```

---

## 🛠️ Como o conjunto foi construído

```mermaid
flowchart LR
    A["🌐 Coleta<br/>VirusShare, theZoo,<br/>malware-samples, ANY.RUN"] --> B["🔎 Verificação<br/>no VirusTotal"]
    B --> C["🏷️ Rotulagem da família<br/>e tabela de referência"]
    C --> D["⚙️ Extração com LIEF<br/>extraction.py → .txt"]
    D --> E["🧩 Conversão<br/>txt-to-json.py → .json"]
    E --> F["📊 Engenharia de features<br/>json-to-csv.py → dataset.csv"]
```

1. **Coleta.** As amostras foram obtidas no [VirusShare](https://virusshare.com/), nos repositórios do GitHub [theZoo](https://github.com/ytisf/theZoo) e [malware-samples](https://github.com/fabrimagic72/malware-samples), e no [ANY.RUN](https://any.run/).
2. **Verificação e rotulagem.** Cada arquivo foi consultado no [VirusTotal](https://www.virustotal.com/) para confirmar que se tratava de ransomware (campo *Threat categories*). A família foi definida principalmente pelo campo *Popular threat label*, complementado por *Family labels*. Cada arquivo foi renomeado para o seu MD5.
3. **Tabela de referência.** Foi montada no estilo do *Microsoft Malware Classification Challenge*, com as colunas `MD5`, `Family`, `Platform`, `Sample by` e `LIEF` (indica se a extração funcionou).
4. **Extração.** O `extraction.py` gerou um `.txt` por amostra com o LIEF 0.11.
5. **Conversão.** O `txt-to-json.py` converte esses `.txt` para JSON no mesmo esquema de chaves do `lief.to_json`. Ele converte apenas o que existe no `.txt` e não inventa nenhum campo.
6. **Features.** O `json-to-csv.py` junta os `.json` em um único CSV com features numéricas, agrupadas como no [EMBER](https://github.com/elastic/ember).

---

## 🦠 Famílias

| Família | Também conhecida como | Amostras no CSV |
|---|---|---:|
| WannaCry | | 54 |
| Xorist | EnCiPhErEd | 35 |
| Satan | | 34 |
| Locky | | 32 |
| Stop | Djvu, KeyPass | 18 |
| GandCrab | | 16 |
| Ryuk | | 15 |
| Sodinokibi | REvil | 14 |
| HiddenTear | | 13 |
| CryptoLocker | | 12 |
| CryptoWall | | 10 |
| Globeimposter | | 10 |
| Shade | Troldesh | 10 |
| TeslaCrypt | | 10 |
| Reveton | | 9 |
| Sage | | 8 |
| VegaLocker | Buran | 8 |
| Petya | | 7 |
| SamSam | | 6 |
| BadRabbit | | 3 |
| **Total** | | **324** |

> [!NOTE]
> Foram coletados 338 arquivos `.txt`, mas o LIEF falhou em 14 deles (todas as 4 amostras de **WipeLocker** e mais 10 amostras de outras famílias). Essas amostras têm o `.txt`, mas não têm `.json` e não estão no CSV. A coluna `LIEF` da `ReferenceTable.xlsx` indica cada caso.
>
> O conjunto é **desbalanceado**: WannaCry tem 54 amostras e BadRabbit tem 3. Leve isso em conta na divisão treino/teste (por exemplo, com estratificação) e na escolha das métricas.

---

## 📊 O `dataset.csv`

Cada linha é uma amostra. As duas primeiras colunas identificam a amostra e as outras 268 são features numéricas. As features binárias valem `0` ou `1` e indicam a presença de algo.

| Grupo | Prefixo | Colunas | Exemplos |
|---|---|---:|---|
| Identificação e rótulo | `md5`, `family` | 2 | `md5`, `family` |
| Cabeçalho DOS | `dos_` | 3 | `dos_addressof_new_exeheader` |
| Rich header | `rich_`, `has_rich_header` | 3 | `rich_numberof_entries` |
| Cabeçalho COFF | `header_` | 17 | `header_numberof_sections`, `header_char_dll` |
| Optional header | `optional_` | 42 | `optional_sizeof_code`, `optional_dll_char_nx_compat` |
| Data directories | `dd_` | 15 | `dd_import_table_size`, `dd_certificate_table_size` |
| Seções | `sections_`, `section_has_` | 24 | `sections_entropy_max`, `sections_write_execute_count` |
| Packers | `packer_` | 7 | `packer_upx`, `packer_themida`, `packer_vmprotect` |
| Ponto de entrada | `entrypoint_` | 4 | `entrypoint_section_entropy` |
| Importações (DLLs) | `imports_`, `lib_` | 27 | `lib_advapi32`, `lib_crypt32`, `lib_ws2_32` |
| Importações (APIs) | `api_` | 92 | `api_CryptEncrypt`, `api_FindFirstFile`, `api_group_crypto_count` |
| Exportações | `exports_`, `has_export` | 2 | `exports_count` |
| Relocações | `relocations_`, `has_relocations` | 3 | `relocations_entries_count` |
| Recursos, manifesto e versão | `resource*`, `manifest_`, `version_`, `icons_` | 18 | `manifest_require_admin`, `resource_has_rcdata` |
| Outras estruturas | `has_tls`, `debug_`, `signature_`, `load_config_` | 11 | `has_signature`, `load_config_has_guard_cf` |

As **APIs** são 84 funções do Windows ligadas a comportamentos típicos de ransomware. Elas formam 8 grupos: `crypto`, `files`, `process`, `registry`, `network`, `antidebug`, `privilege` e `service`. Cada grupo também tem uma coluna de contagem (`api_group_<grupo>_count`). Os sufixos `A`, `W` e `Ex` são ignorados na comparação, então `CreateFileW` conta como `CreateFile`.

### Uso rápido

```python
import pandas as pd
from sklearn.model_selection import train_test_split

df = pd.read_csv("files/dataset.csv")

X = df.drop(columns=["md5", "family"])
y = df["family"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, stratify=y, random_state=42
)
```

---

## 🔁 Reproduzindo o pipeline

Pré-requisitos: Python 3 e `pip install lief`.

```bash
# 1. extrair as características de um PE (gera <arquivo>.txt e <arquivo>.json)
python3 code/extraction.py <arquivo_pe>

# 2. converter os .txt do LIEF 0.11 para JSON (padrão: files/extracted-features-lief)
python3 code/txt-to-json.py [pasta]

# 3. gerar o CSV (padrão: files/extracted-features-lief → files/dataset.csv)
python3 code/json-to-csv.py [pasta_entrada] [arquivo_saida.csv]
```

> [!WARNING]
> Se for baixar os binários originais para reproduzir a extração, trabalhe **somente em ambiente isolado** (máquina virtual sem rede, sem pastas compartilhadas). São ransomwares reais e funcionais.

Os scripts `extraction-safe-files.py` e `script-safe-files.sh` fazem a mesma extração para arquivos PE **benignos** (LIEF 1.0). Eles esperam os arquivos em `files/portable-executable-files/safe-files/`, que não é distribuída neste repositório.

---

## ⚖️ Uso responsável

Este conjunto de dados se destina **exclusivamente a pesquisa e educação em segurança da informação**, especialmente ao desenvolvimento de técnicas de detecção e classificação de malware. Os rótulos vêm de mecanismos de antivírus agregados pelo VirusTotal e podem conter erros.

<div align="center">
<sub>Faculdade de Computação (FACOM) · Universidade Federal de Uberlândia (UFU)</sub>
</div>
