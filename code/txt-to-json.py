#!/usr/bin/python3

#Converte os .txt de caracteristicas gerados pelo LIEF antigo (print(binaryFile), versao 0.11)
#em arquivos .json no mesmo formato de chaves do lief.to_json (modelo: ChromeSetup.json).
#
#Somente informacoes presentes no .txt sao convertidas: campos que o .txt nao possui
#(ex.: dos_header.reserved, sections.numberof_line_numbers) ficam de fora, nada eh inventado.
#Campos que existem no .txt mas nao no modelo (ex.: tamanhos das secoes, TLS, exports) sao mantidos.
#
#Chamada do programa: py txt-to-json.py [pasta]
#Sem argumento, usa a pasta ../files/extracted-features-lief (relativa a este script).
#Cada arquivo.txt gera arquivo.json na mesma pasta. Arquivos .txt vazios ou com "None" (falha na extracao) sao ignorados.

import sys
import os
import re
import json

ANSI = re.compile(r'\x1b\[[0-9;]*m')

#flags do cabecalho COFF e do optional header (valores da especificacao PE)
HEADER_CHARACTERISTICS = {
    'RELOCS_STRIPPED': 0x1, 'EXECUTABLE_IMAGE': 0x2, 'LINE_NUMS_STRIPPED': 0x4, 'LOCAL_SYMS_STRIPPED': 0x8,
    'AGGRESSIVE_WS_TRIM': 0x10, 'LARGE_ADDRESS_AWARE': 0x20, 'BYTES_REVERSED_LO': 0x80, 'CHARA_32BIT_MACHINE': 0x100,
    'DEBUG_STRIPPED': 0x200, 'REMOVABLE_RUN_FROM_SWAP': 0x400, 'NET_RUN_FROM_SWAP': 0x800, 'SYSTEM': 0x1000,
    'DLL': 0x2000, 'UP_SYSTEM_ONLY': 0x4000, 'BYTES_REVERSED_HI': 0x8000,
}
DLL_CHARACTERISTICS = {
    'HIGH_ENTROPY_VA': 0x20, 'DYNAMIC_BASE': 0x40, 'FORCE_INTEGRITY': 0x80, 'NX_COMPAT': 0x100,
    'NO_ISOLATION': 0x200, 'NO_SEH': 0x400, 'NO_BIND': 0x800, 'APPCONTAINER': 0x1000, 'WDM_DRIVER': 0x2000,
    'GUARD_CF': 0x4000, 'TERMINAL_SERVER_AWARE': 0x8000,
}
OPTIONAL_MAGIC = {0x10b: 'PE32', 0x20b: 'PE32_PLUS'}
RELOCATION_TYPES = {'ABSOLUTE': 0, 'HIGH': 1, 'LOW': 2, 'HIGHLOW': 3, 'HIGHADJ': 4, 'DIR64': 10}
FILE_OS = {
    'UNKNOWN': 0x0, 'WINDOWS16': 0x1, 'PM16': 0x2, 'PM32': 0x3, 'WINDOWS32': 0x4, 'DOS': 0x10000,
    'DOS_WINDOWS16': 0x10001, 'DOS_WINDOWS32': 0x10004, 'OS216': 0x20000, 'OS216_PM16': 0x20002,
    'OS232': 0x30000, 'OS232_PM32': 0x30003, 'NT': 0x40000, 'NT_WINDOWS32': 0x40004,
}
FILE_TYPE = {'UNKNOWN': 0, 'APP': 1, 'DLL': 2, 'DRV': 3, 'FONT': 4, 'VXD': 5, 'STATIC_LIB': 7}

warnings = []


def hx(s):
    return int(s.strip(), 16)


def num(s):
    #valores com prefixo 0x sao hexadecimais, os demais decimais (formato do Load Configuration)
    s = s.strip()
    return int(s, 16) if s.lower().startswith('0x') else int(s)


def flags(names, table, where):
    value = 0
    for n in names:
        if n in table:
            value |= table[n]
        else:
            warnings.append(where + ': flag desconhecida ' + n)
    return value


def fields(lines):
    #linhas "Rotulo:   valor" -> dicionario
    d = {}
    for l in lines:
        m = re.match(r'^([^:]+?)\s*:\s?(.*)$', l)
        if m:
            d[m.group(1).strip()] = m.group(2).strip()
    return d


def split_blocks(lines):
    #divide o arquivo em blocos pelo padrao "Titulo" seguido de linha "====="
    blocks = []
    title, body = None, []
    i = 0
    while i < len(lines):
        if i + 1 < len(lines) and lines[i].strip() and re.fullmatch(r'=+', lines[i + 1]) \
                and len(lines[i + 1]) == len(lines[i].rstrip()):
            if title is not None:
                blocks.append((title, body))
            title, body = lines[i].strip(), []
            i += 2
            continue
        if title is not None:
            body.append(lines[i])
        i += 1
    if title is not None:
        blocks.append((title, body))
    return blocks


def parse_dos(body):
    f = fields(body)
    keys = {
        'Magic': 'magic', 'Used Bytes In The LastPage': 'used_bytes_in_last_page',
        'File Size In Pages': 'file_size_in_pages', 'Number Of Relocation': 'numberof_relocation',
        'Header Size In Paragraphs': 'header_size_in_paragraphs', 'Minimum Extra Paragraphs': 'minimum_extra_paragraphs',
        'Maximum Extra Paragraphs': 'maximum_extra_paragraphs', 'Initial Relative SS': 'initial_relative_ss',
        'Initial SP': 'initial_sp', 'Checksum': 'checksum', 'Initial IP': 'initial_ip',
        'Initial Relative CS': 'initial_relative_cs', 'Address Of Relocation Table': 'addressof_relocation_table',
        'Overlay Number': 'overlay_number', 'OEM id': 'oem_id', 'OEM info': 'oem_info',
        'Address Of New Exe Header': 'addressof_new_exeheader',
    }
    return {v: hx(f[k]) for k, v in keys.items() if k in f}


def parse_rich(body):
    rich = {'entries': []}
    for l in body:
        m = re.match(r'^Key:\s*([0-9a-fA-F]+)', l)
        if m:
            rich['key'] = hx(m.group(1))
        m = re.match(r'^\s*- ID: 0x([0-9a-fA-F]+) Build ID: 0x([0-9a-fA-F]+) Count: (\d+)', l)
        if m:
            rich['entries'].append({'id': hx(m.group(1)), 'build_id': hx(m.group(2)), 'count': int(m.group(3))})
    return rich


def parse_header(body):
    f = fields(body)
    chars = [c.strip() for c in f.get('Characteristics', '').split(' - ') if c.strip()]
    return {
        'signature': [hx(b) for b in f['Signature'].split()],
        'machine': f['Machine'],
        'numberof_sections': hx(f['Number Of Sections']),
        'pointerto_symbol_table': hx(f['Pointer To Symbol Table']),
        'numberof_symbols': hx(f['Number Of Symbols']),
        'sizeof_optional_header': hx(f['Size Of Optional Header']),
        'characteristics': flags(chars, HEADER_CHARACTERISTICS, 'header.characteristics'),
        'time_date_stamp': hx(f['Time Date Stamp']),
    }


def parse_optional(body):
    f = fields(body)
    keys = {
        'Major Linker Version': 'major_linker_version', 'Minor Linker Version': 'minor_linker_version',
        'Size Of Code': 'sizeof_code', 'Size Of Initialized Data': 'sizeof_initialized_data',
        'Size Of Uninitialized Data': 'sizeof_uninitialized_data', 'Address Of Entry Point': 'addressof_entrypoint',
        'Base Of Code': 'baseof_code', 'Base Of Data': 'baseof_data', 'Image Base': 'imagebase',
        'Section Alignment': 'section_alignment', 'File Alignment': 'file_alignment',
        'Major Operating System Version': 'major_operating_system_version',
        'Minor Operating System Version': 'minor_operating_system_version',
        'Major Image Version': 'major_image_version', 'Minor Image Version': 'minor_image_version',
        'Major Subsystem Version': 'major_subsystem_version', 'Minor Subsystem Version': 'minor_subsystem_version',
        'Win32 Version Value': 'win32_version_value', 'Size Of Image': 'sizeof_image',
        'Size Of Headers': 'sizeof_headers', 'CheckSum': 'checksum', 'Size Of Stack Reserve': 'sizeof_stack_reserve',
        'Size Of Stack Commit': 'sizeof_stack_commit', 'Size Of Heap Reserve': 'sizeof_heap_reserve',
        'Size Of Heap Commit': 'sizeof_heap_commit', 'Loader Flags': 'loader_flags',
        'Number Of RVA And Size': 'numberof_rva_and_size',
    }
    opt = {v: hx(f[k]) for k, v in keys.items() if k in f}
    magic = hx(f['Magic'])
    opt['magic'] = OPTIONAL_MAGIC.get(magic, magic)
    opt['subsystem'] = f['Subsystem']
    #DLL Characteristics: lista de "- FLAG" logo abaixo do rotulo
    dll = []
    start = next(i for i, l in enumerate(body) if l.startswith('DLL Characteristics:'))
    for l in body[start + 1:]:
        m = re.match(r'^- (\S+)', l)
        if not m:
            break
        dll.append(m.group(1))
    opt['dll_characteristics'] = flags(dll, DLL_CHARACTERISTICS, 'optional_header.dll_characteristics')
    return opt


def parse_data_directories(body):
    dirs, cur = [], None
    for l in body:
        m = re.match(r'^Data directory "(.*)"', l)
        if m:
            cur = {'type': m.group(1)}
            dirs.append(cur)
            continue
        m = re.match(r'^(RVA|Size): 0x\s*([0-9a-fA-F]+)', l)
        if m and cur is not None:
            cur['RVA' if m.group(1) == 'RVA' else 'size'] = hx(m.group(2))
            continue
        m = re.match(r'^Section:\s*(.*)$', l)
        if m and cur is not None:
            cur['section'] = m.group(1).strip()
    return dirs


SECTION_RE = re.compile(r'^(.*?)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+'
                        r'(-?nan|-?inf|[-+0-9.e]+)\s*(.*)$')


def parse_sections(body):
    sections = []
    for l in body:
        if not l.strip():
            continue
        m = SECTION_RE.match(l)
        if not m:
            warnings.append('sections: linha nao reconhecida: ' + repr(l))
            continue
        try:
            entropy = float(m.group(7))
        except ValueError:
            entropy = None
        sections.append({
            'name': m.group(1).strip(),
            'virtual_size': hx(m.group(2)),
            'virtual_address': hx(m.group(3)),
            'size': hx(m.group(4)),
            'offset': hx(m.group(5)),
            'pointerto_relocation': hx(m.group(6)),
            'entropy': entropy,
            'characteristics': [c.strip() for c in m.group(8).split(' - ') if c.strip()],
        })
    return sections


HEX = re.compile(r'[0-9a-f]+')


def parse_import_entry(l):
    #formato: "\t - " + nome (33) + data (20) + iat_value (20) + hint (20), colunas alinhadas a esquerda.
    #nomes com 33+ caracteres ficam grudados no valor seguinte; importacoes por ordinal nao tem coluna de nome.
    rest = re.sub(r'^\s*- ', '', l)
    cols = [rest[-60:-40], rest[-40:-20], rest[-20:]]
    if len(rest) >= 60 and all(re.fullmatch(r'[0-9a-f]+ *', c) for c in cols):
        name, data, iat, hint = rest[:-60].strip(), cols[0], cols[1], cols[2]
    else:
        #linha sem o preenchimento final: leitura pelos tokens da direita
        toks = rest.split()
        if len(toks) < 3 or not all(HEX.fullmatch(t) for t in toks[-2:]):
            return None
        if len(toks) >= 4 and HEX.fullmatch(toks[-3]):
            name, data, iat, hint = ' '.join(toks[:-3]), toks[-3], toks[-2], toks[-1]
        elif len(toks) == 3 and HEX.fullmatch(toks[0]):
            name, data, iat, hint = '', toks[0], toks[1], toks[2]
        elif len(toks) == 3 and toks[0].endswith(toks[1]) and len(toks[0]) > len(toks[1]):
            #nome grudado no campo data (data == iat_value quando a importacao nao esta vinculada)
            name, data, iat, hint = toks[0][:-len(toks[1])], toks[1], toks[1], toks[2]
        else:
            return None
    entry = {'name': name, 'data': hx(data), 'iat_value': hx(iat), 'hint': hx(hint)}
    if name == '' and entry['data'] & 0x8000000080000000:
        entry['ordinal'] = entry['data'] & 0xffff
    return entry


IMPORT_LIB_RE = re.compile(r'^(.*?)\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s*$')


def parse_imports(body):
    #biblioteca: nome (20) + ILT RVA, IAT RVA, forwarder chain, timedatestamp (10 cada)
    imports, cur = [], None
    for l in body:
        if not l.strip():
            continue
        if re.match(r'^\s+- ', l):
            entry = parse_import_entry(l) if cur is not None else None
            if entry is None:
                warnings.append('imports: entrada nao reconhecida: ' + repr(l))
                continue
            cur['entries'].append(entry)
            continue
        m = IMPORT_LIB_RE.match(l)
        if not m:
            warnings.append('imports: biblioteca nao reconhecida: ' + repr(l))
            continue
        cur = {
            'name': m.group(1).strip(),
            'import_lookup_table_rva': hx(m.group(2)),
            'import_address_table_rva': hx(m.group(3)),
            'forwarder_chain': hx(m.group(4)),
            'timedatestamp': hx(m.group(5)),
            'entries': [],
        }
        imports.append(cur)
    return imports


def parse_relocations(body):
    relocs, cur = [], None
    for l in body:
        m = re.match(r'^([0-9a-f]+)\s+([0-9a-f]+)\s*$', l)
        if m:
            cur = {'virtual_address': hx(m.group(1)), 'block_size': hx(m.group(2)), 'entries': []}
            relocs.append(cur)
            continue
        m = re.match(r'^\s+- (\S+)\s+([0-9a-f]+)\s*$', l)
        if m and cur is not None:
            t, pos = m.group(1), hx(m.group(2))
            entry = {'type': t, 'position': pos}
            if t in RELOCATION_TYPES:
                entry['data'] = (RELOCATION_TYPES[t] << 12) | pos
            else:
                warnings.append('relocations: tipo desconhecido ' + t)
            cur['entries'].append(entry)
    return relocs


def parse_resources_tree(body):
    root = {'childs': []}
    stack = [(-1, root)]
    for l in body:
        l = ANSI.sub('', l)
        m = re.match(r'^(\s*)\[(Directory|Data)\] (.*)$', l)
        if not m:
            continue
        depth, kind, rest = len(m.group(1)), m.group(2), m.group(3).strip()
        node = {}
        mid = re.match(r'^ID: (\d+)(?: - (.*))?$', rest)
        if mid:
            node['id'] = int(mid.group(1))
        else:
            node['name'] = rest
        if kind == 'Directory':
            node['childs'] = []
        while stack[-1][0] >= depth:
            stack.pop()
        stack[-1][1].setdefault('childs', []).append(node)
        if kind == 'Directory':
            stack.append((depth, node))
    return root


def parse_icons(text):
    icons = []
    for m in re.finditer(r'Icon #\d+ : \n(.*?)(?:\n\n|\Z)', text, re.S):
        f = fields(m.group(1).split('\n'))
        icon = {}
        if 'ID' in f:
            icon['id'] = hx(f['ID'])
        ms = re.match(r'(\d+)x(\d+)', f.get('Size', ''))
        if ms:
            icon['width'], icon['height'] = int(ms.group(1)), int(ms.group(2))
        for k, v in (('Color count', 'color_count'), ('Reserved', 'reserved'), ('Planes', 'planes'), ('Bit count', 'bit_count')):
            if k in f:
                icon[v] = hx(f[k])
        icons.append(icon)
    return icons


def parse_manifest(body):
    out = []
    for l in body:
        if re.match(r'^(Icon|Dialog) #\d+ : ', l):
            break
        out.append(l)
    return '\n'.join(out).strip('\n')


def parse_version(blocks):
    #blocos Version, Fixed file info, String file info e Var file info
    version = {}
    if 'Version' in blocks:
        f = fields(blocks['Version'])
        if 'type' in f:
            version['type'] = int(f['type'])
        if 'key' in f:
            version['key'] = f['key']
    if 'Fixed file info' in blocks:
        f = fields(blocks['Fixed file info'])
        info = {'signature': hx(f['Signature']), 'struct_version': hx(f['Struct version'])}
        for label, prefix in (('File version', 'file_version'), ('Product version', 'product_version')):
            p = [int(x) for x in f[label].split(' - ')]
            info[prefix + '_ms'] = (p[0] << 16) | p[1]
            info[prefix + '_ls'] = (p[2] << 16) | p[3]
        info['file_os'] = FILE_OS.get(f['File OS'])
        info['file_type'] = FILE_TYPE.get(f['File type'])
        version['file_info'] = info
    if 'String file info' in blocks:
        body = blocks['String file info']
        sfi = {'items': []}
        cur = None
        for l in body:
            m = re.match(r'^(type|key):\s*(.*)$', l)
            if m:
                key, val = m.group(1), m.group(2).strip()
                if 'key' not in sfi or ('type' not in sfi and key == 'type'):
                    #primeiras linhas: o proprio StringFileInfo
                    sfi[key] = int(val) if key == 'type' else val
                else:
                    if key == 'type':
                        cur = {'type': int(val), 'values': []}
                        sfi['items'].append(cur)
                    else:
                        cur['key'] = val.split(':')[0].strip()
                continue
            m = re.match(r"^\s+'(.*?)': '(.*)'\s*$", l)
            if m and cur is not None:
                cur['values'].append([m.group(1), m.group(2)])
                continue
            if re.match(r'^(Icon|Dialog) #\d+ : ', l):
                break
        version['string_file_info'] = sfi
    if 'Var file info' in blocks:
        f = fields(blocks['Var file info'])
        vfi = {}
        if 'type' in f:
            vfi['type'] = int(f['type'])
        if 'key' in f:
            vfi['key'] = f['key']
        if 'Translations' in f:
            vfi['translations'] = [t.strip() for t in f['Translations'].split(' - ') if t.strip()]
        version['var_file_info'] = vfi
    return version


def parse_tls(body):
    f = fields(body)
    return {
        'addressof_index': hx(f['Address Of Index']),
        'addressof_callbacks': hx(f['Address Of Callbacks']),
        'addressof_raw_data': [hx(f['Virtual Address of RawData (start)']), hx(f['Virtual Address of RawData (end)'])],
        'sizeof_zero_fill': hx(f['Size Of Zero Fill']),
        'section': f['Associated section'],
    }


def parse_export(body):
    lines = [l for l in body if l.strip()]
    export = {'name': lines[0].strip() if lines else '', 'entries': []}
    for l in lines[1:]:
        parts = l.rstrip().rsplit(None, 2)
        if len(parts) == 3 and re.fullmatch(r'[0-9a-f]+', parts[1]) and re.fullmatch(r'[0-9a-f]+', parts[2]):
            name, ordinal, address = parts
        elif len(parts) == 2 and all(re.fullmatch(r'[0-9a-f]+', p) for p in parts):
            name, (ordinal, address) = '', parts
        else:
            warnings.append('export: linha nao reconhecida: ' + repr(l))
            continue
        export['entries'].append({'name': name.strip(), 'ordinal': hx(ordinal), 'address': hx(address)})
    return export


def parse_debug(body):
    keys = {
        'Characteristics': 'characteristics', 'Timestamp': 'timestamp', 'Major version': 'major_version',
        'Minor version': 'minor_version', 'Size of data': 'sizeof_data', 'Address of rawdata': 'addressof_rawdata',
        'Pointer to rawdata': 'pointerto_rawdata',
    }
    entries, cur = [], None
    for l in body:
        m = re.match(r'^([^:]+?)\s*:\s*(.*)$', l)
        if not m:
            continue
        k, v = m.group(1).strip(), m.group(2).strip()
        if k == 'Characteristics':
            cur = {}
            entries.append(cur)
        if cur is None:
            continue
        if k in keys:
            cur[keys[k]] = hx(v)
        elif k == 'Type':
            cur['type'] = None if v == 'Out of range' else v
        elif k == 'Code View Signature':
            cur['code_view_signature'] = v
        elif k == 'POGO Signature':
            cur['pogo_signature'] = v
    return entries


def parse_load_configuration(body):
    keys = {
        'Characteristics': 'characteristics', 'Timedatestamp': 'timedatestamp', 'Major version': 'major_version',
        'Minor version': 'minor_version', 'Global flags clear': 'global_flags_clear', 'Global flags set': 'global_flags_set',
        'Critical section default timeout': 'critical_section_default_timeout',
        'Decommit free block threshold': 'decommit_free_block_threshold',
        'Decommit total free threshold': 'decommit_total_free_threshold', 'Lock prefix table': 'lock_prefix_table',
        'Maximum allocation size': 'maximum_allocation_size', 'Virtual memory threshold': 'virtual_memory_threshold',
        'Process affinity mask': 'process_affinity_mask', 'Process heap flags': 'process_heap_flags',
        'CSD Version': 'csd_version', 'Reserved 1': 'reserved1', 'Edit list': 'editlist',
        'Security cookie': 'security_cookie', 'SE handler table': 'se_handler_table', 'SE handler count': 'se_handler_count',
        'GCF check function pointer': 'guard_cf_check_function_pointer',
        'GCF dispatch function pointer': 'guard_cf_dispatch_function_pointer',
        'GCF function table': 'guard_cf_function_table', 'GCF Function count': 'guard_cf_function_count',
    }
    f = fields(body)
    lc = {v: num(f[k]) for k, v in keys.items() if k in f}
    if 'Version' in f:
        lc['version'] = f['Version']
    if 'Guard flags' in f:
        m = re.search(r'\((0x[0-9a-fA-F]+)\)', f['Guard flags'])
        lc['guard_flags'] = int(m.group(1), 16) if m else f['Guard flags']
    return lc


def parse_serial(s):
    return [hx(b) for b in s.split(':')] if s and s != 'N/A' else []


def parse_date(s):
    return [int(x) for x in re.split(r'[- :]', s.strip())]


def parse_signature(blocks):
    sig = {}
    f = fields(blocks.get('Signature', []))
    if 'Version' in f:
        sig['version'] = int(f['Version'])
    if 'Digest Algorithm' in f:
        sig['digest_algorithm'] = f['Digest Algorithm']
    if 'Content Info' in blocks:
        f = fields(blocks['Content Info'])
        sig['content_info'] = {'content_type': f.get('Content Type'), 'type': f.get('Type'),
                               'digest_algorithm': f.get('Digest Algorithm')}
    if 'Certificates' in blocks:
        certs, cur = [], None
        for l in blocks['Certificates']:
            m = re.match(r'^([^:]+?)\s*:\s+(.*)$', l)
            if not m:
                continue
            k, v = m.group(1).strip(), m.group(2).strip()
            if k == 'Version':
                cur = {'version': int(v)}
                certs.append(cur)
            elif k == 'Serial Number':
                cur['serial_number'] = parse_serial(v)
            elif k == 'Signature Algorithm':
                cur['signature_algorithm'] = v
            elif k == 'Valid from':
                cur['valid_from'] = parse_date(v)
            elif k == 'Valid to':
                cur['valid_to'] = parse_date(v)
            elif k == 'Issuer':
                cur['issuer'] = v
            elif k == 'Subject':
                cur['subject'] = v
        sig['certificates'] = certs
    if 'Signer Info' in blocks:
        f = fields(blocks['Signer Info'])
        sig['signer_info'] = [{
            'version': int(f['Version']) if 'Version' in f else None,
            'serial_number': parse_serial(f.get('Serial Number', '')),
            'issuer': f.get('Issuer DN'),
            'digest_algorithm': f.get('Digest Algorithm'),
            'encryption_algorithm': f.get('Signature algorithm'),
            'content_type': f.get('Content type'),
            'program_name': f.get('Program name'),
            'url': f.get('URL'),
        }]
    return sig


def parse_symbols(body):
    symbols = []
    for l in body:
        if not l.strip():
            continue
        parts = l.rsplit(None, 5)
        if len(parts) == 6:
            name, value, section, base, complex_, storage = parts
        elif len(parts) == 5:
            name, (value, section, base, complex_, storage) = '', parts
        else:
            warnings.append('symbols: linha nao reconhecida: ' + repr(l))
            continue
        symbols.append({'name': name.strip(), 'value': hx(value), 'section': section,
                        'base_type': base, 'complex_type': complex_, 'storage_class': storage})
    return symbols


def check(result, name):
    #verificacoes de consistencia entre campos, para confirmar que a leitura das colunas esta correta
    if len(result.get('sections', [])) != result['header']['numberof_sections']:
        warnings.append(name + ': numero de secoes diferente do cabecalho')
    #o LIEF 0.11 nao imprime o ultimo data directory (reservado), entao sao 15 para 16 declarados
    if len(result.get('data_directories', [])) not in (15, 16):
        warnings.append(name + ': numero de data directories inesperado')
    #a tabela IAT do data directory deve conter os enderecos IAT das bibliotecas importadas
    iat = next((d for d in result.get('data_directories', []) if d['type'] == 'IAT'), None)
    if iat and iat['size'] and result.get('imports'):
        for imp in result['imports']:
            if not (iat['RVA'] <= imp['import_address_table_rva'] < iat['RVA'] + iat['size']):
                warnings.append(name + ': IAT da biblioteca ' + imp['name'] + ' fora do data directory IAT')
                break
    for r in result.get('relocations', []):
        if r['block_size'] != 8 + 2 * len(r['entries']):
            warnings.append(name + ': bloco de relocation com tamanho inconsistente')
            break


def convert(path):
    text = open(path, encoding='utf-8', errors='replace').read().replace('\r', '')
    if text.strip() in ('None', ''):
        return None
    lines = text.split('\n')
    blocks_list = split_blocks(lines)
    blocks = {}
    for title, body in blocks_list:
        blocks.setdefault(title, body)

    result = {}
    result['dos_header'] = parse_dos(blocks['Dos Header'])
    if 'Rich Header' in blocks:
        result['rich_header'] = parse_rich(blocks['Rich Header'])
    result['header'] = parse_header(blocks['Header'])
    result['optional_header'] = parse_optional(blocks['Optional Header'])
    result['entrypoint'] = result['optional_header']['imagebase'] + result['optional_header']['addressof_entrypoint']
    result['data_directories'] = parse_data_directories(blocks['Data directories'])
    result['sections'] = parse_sections(blocks['Sections'])
    if 'TLS' in blocks:
        result['tls'] = parse_tls(blocks['TLS'])
    if 'Signature' in blocks:
        result['signatures'] = [parse_signature(blocks)]
    if 'Imports' in blocks:
        result['imports'] = parse_imports(blocks['Imports'])
    if 'Debug' in blocks:
        result['debug'] = parse_debug(blocks['Debug'])
    if 'Export' in blocks:
        result['export'] = parse_export(blocks['Export'])
    if 'Relocations' in blocks:
        result['relocations'] = parse_relocations(blocks['Relocations'])
    if 'Resources' in blocks:
        result['resources_tree'] = parse_resources_tree(blocks['Resources'])
        manager = {}
        if 'Manifest' in blocks:
            manager['manifest'] = parse_manifest(blocks['Manifest'])
        version = parse_version(blocks)
        if version:
            manager['version'] = [version]
        icons = parse_icons(text)
        if icons:
            manager['icons'] = icons
        result['resources_manager'] = manager
    if 'Symbols' in blocks:
        symbols = parse_symbols(blocks['Symbols'])
        if symbols:
            result['symbols'] = symbols
    if 'Load Configuration' in blocks:
        result['load_configuration'] = parse_load_configuration(blocks['Load Configuration'])
    check(result, path)
    return result


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    folder = sys.argv[1] if len(sys.argv) > 1 else os.path.join(script_dir, '..', 'files', 'extracted-features-lief')
    ok, skipped, failed = 0, [], []
    for root, _, files in os.walk(folder):
        for name in sorted(files):
            if not name.endswith('.txt'):
                continue
            path = os.path.join(root, name)
            try:
                result = convert(path)
            except Exception as e:
                failed.append((path, repr(e)))
                continue
            if result is None:
                skipped.append(path)
                continue
            out = open(os.path.splitext(path)[0] + '.json', 'w', encoding='utf-8')
            print(json.dumps(result, indent=2, sort_keys=True), file=out)
            out.close()
            ok += 1
    print('Convertidos: %d' % ok)
    print('Ignorados (extracao original falhou, .txt vazio ou com "None"): %d' % len(skipped))
    for p in skipped:
        print('  ' + os.path.relpath(p, folder))
    print('Erros: %d' % len(failed))
    for p, e in failed:
        print('  ' + os.path.relpath(p, folder) + ': ' + e)
    print('Avisos: %d' % len(warnings))
    for w in warnings[:50]:
        print('  ' + w)


if __name__ == '__main__':
    main()
