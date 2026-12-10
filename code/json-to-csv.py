#!/usr/bin/python3

#Junta os .json de caracteristicas (gerados pelo txt-to-json.py) em um unico .csv para aprendizado de maquina.
#Uma linha por amostra; colunas numericas (0/1 para presenca de algo), inspiradas nos grupos de
#caracteristicas do EMBER: cabecalhos, secoes, importacoes, exportacoes, recursos, data directories etc.
#
#Colunas de identificacao/rotulo: md5 (nome do arquivo) e family (nome da pasta da familia).
#
#Chamada do programa: py json-to-csv.py [pasta_entrada] [arquivo_saida.csv]
#Padrao: ../files/extracted-features-lief e ../files/dataset.csv (relativos a este script).

import sys
import os
import csv
import json
import glob

#flags do cabecalho COFF (bit -> nome da coluna)
HEADER_FLAGS = {
    0x1: 'relocs_stripped', 0x2: 'executable_image', 0x4: 'line_nums_stripped', 0x8: 'local_syms_stripped',
    0x20: 'large_address_aware', 0x100: '32bit_machine', 0x200: 'debug_stripped',
    0x400: 'removable_run_from_swap', 0x800: 'net_run_from_swap', 0x1000: 'system', 0x2000: 'dll',
}
DLL_FLAGS = {
    0x20: 'high_entropy_va', 0x40: 'dynamic_base', 0x80: 'force_integrity', 0x100: 'nx_compat',
    0x200: 'no_isolation', 0x400: 'no_seh', 0x800: 'no_bind', 0x1000: 'appcontainer', 0x2000: 'wdm_driver',
    0x4000: 'guard_cf', 0x8000: 'terminal_server_aware',
}
OPTIONAL_FIELDS = [
    'major_linker_version', 'minor_linker_version', 'sizeof_code', 'sizeof_initialized_data',
    'sizeof_uninitialized_data', 'addressof_entrypoint', 'baseof_code', 'baseof_data', 'imagebase',
    'section_alignment', 'file_alignment', 'major_operating_system_version', 'minor_operating_system_version',
    'major_image_version', 'minor_image_version', 'major_subsystem_version', 'minor_subsystem_version',
    'win32_version_value', 'sizeof_image', 'sizeof_headers', 'checksum', 'sizeof_stack_reserve',
    'sizeof_stack_commit', 'sizeof_heap_reserve', 'sizeof_heap_commit', 'loader_flags', 'numberof_rva_and_size',
]
DATA_DIRECTORIES = [
    'EXPORT_TABLE', 'IMPORT_TABLE', 'RESOURCE_TABLE', 'EXCEPTION_TABLE', 'CERTIFICATE_TABLE',
    'BASE_RELOCATION_TABLE', 'DEBUG', 'ARCHITECTURE', 'GLOBAL_PTR', 'TLS_TABLE', 'LOAD_CONFIG_TABLE',
    'BOUND_IMPORT', 'IAT', 'DELAY_IMPORT_DESCRIPTOR', 'CLR_RUNTIME_HEADER',
]
STANDARD_SECTIONS = {'.text', '.data', '.rdata', '.rsrc', '.reloc', '.idata', '.edata', '.pdata', '.tls',
                     '.bss', '.crt', '.gfids', '.didat', 'code', 'data', 'bss', '.itext'}
PACKER_SECTIONS = {'upx0': 'upx', 'upx1': 'upx', 'upx2': 'upx', '.aspack': 'aspack', '.adata': 'aspack',
                   '.mpress1': 'mpress', '.mpress2': 'mpress', '.petite': 'petite', '.themida': 'themida',
                   '.vmp0': 'vmprotect', '.vmp1': 'vmprotect', '.nsp0': 'nspack', '.nsp1': 'nspack'}

#bibliotecas mais frequentes no conjunto + as associadas a criptografia, rede e .NET
LIBRARIES = [
    'kernel32.dll', 'advapi32.dll', 'user32.dll', 'msvcrt.dll', 'shell32.dll', 'gdi32.dll', 'ole32.dll',
    'netapi32.dll', 'ws2_32.dll', 'wininet.dll', 'shlwapi.dll', 'mpr.dll', 'comctl32.dll', 'oleaut32.dll',
    'crypt32.dll', 'mscoree.dll', 'iphlpapi.dll', 'psapi.dll', 'urlmon.dll', 'bcrypt.dll', 'rstrtmgr.dll',
    'ntdll.dll', 'winhttp.dll', 'version.dll',
]
#funcoes de API ligadas a comportamentos tipicos de ransomware (sufixos A/W/Ex ignorados na comparacao)
APIS = {
    'crypto': ['CryptAcquireContext', 'CryptGenKey', 'CryptEncrypt', 'CryptDecrypt', 'CryptImportKey',
               'CryptExportKey', 'CryptGenRandom', 'CryptCreateHash', 'CryptHashData', 'CryptDeriveKey',
               'CryptDestroyKey', 'CryptStringToBinary', 'CryptBinaryToString', 'BCryptEncrypt', 'BCryptGenRandom'],
    'files': ['FindFirstFile', 'FindNextFile', 'CreateFile', 'ReadFile', 'WriteFile', 'DeleteFile', 'MoveFile',
              'CopyFile', 'SetFileAttributes', 'GetFileAttributes', 'GetLogicalDrives', 'GetDriveType',
              'GetLogicalDriveStrings', 'FindFirstVolume', 'SetFilePointer', 'GetFileSize'],
    'process': ['CreateProcess', 'OpenProcess', 'TerminateProcess', 'CreateToolhelp32Snapshot', 'Process32First',
                'Process32Next', 'ShellExecute', 'WinExec', 'CreateRemoteThread', 'WriteProcessMemory',
                'VirtualAlloc', 'VirtualProtect', 'GetProcAddress', 'LoadLibrary', 'GetModuleHandle'],
    'registry': ['RegOpenKey', 'RegSetValue', 'RegCreateKey', 'RegQueryValue', 'RegDeleteKey', 'RegDeleteValue'],
    'network': ['InternetOpen', 'InternetConnect', 'InternetOpenUrl', 'HttpSendRequest', 'HttpOpenRequest',
                'URLDownloadToFile', 'WSAStartup', 'socket', 'connect', 'send', 'recv', 'gethostbyname',
                'NetShareEnum', 'WNetOpenEnum', 'WNetEnumResource'],
    'antidebug': ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'OutputDebugString', 'GetTickCount',
                  'QueryPerformanceCounter', 'Sleep'],
    'privilege': ['AdjustTokenPrivileges', 'OpenProcessToken', 'LookupPrivilegeValue', 'GetUserName',
                  'GetComputerName'],
    'service': ['OpenSCManager', 'CreateService', 'OpenService', 'StartService', 'ControlService',
                'DeleteService'],
}


def strip_suffix(name):
    for s in ('ExW', 'ExA', 'Ex', 'W', 'A'):
        if name.endswith(s) and len(name) > len(s) + 3:
            return name[:-len(s)]
    return name


def stats(values):
    if not values:
        return 0, 0, 0
    return min(values), max(values), sum(values) / len(values)


def features(d):
    f = {}

    #cabecalho DOS
    dos = d['dos_header']
    f['dos_addressof_new_exeheader'] = dos.get('addressof_new_exeheader', 0)
    f['dos_used_bytes_in_last_page'] = dos.get('used_bytes_in_last_page', 0)
    f['dos_file_size_in_pages'] = dos.get('file_size_in_pages', 0)

    #rich header (presente em binarios gerados por ferramentas da Microsoft)
    rich = d.get('rich_header', {})
    f['has_rich_header'] = int(bool(rich))
    f['rich_numberof_entries'] = len(rich.get('entries', []))
    f['rich_total_count'] = sum(e['count'] for e in rich.get('entries', []))

    #cabecalho COFF
    h = d['header']
    f['header_machine_amd64'] = int(h['machine'] == 'AMD64')
    f['header_numberof_sections'] = h['numberof_sections']
    f['header_numberof_symbols'] = h['numberof_symbols']
    f['header_pointerto_symbol_table'] = h['pointerto_symbol_table']
    f['header_sizeof_optional_header'] = h['sizeof_optional_header']
    f['header_time_date_stamp'] = h['time_date_stamp']
    for bit, name in HEADER_FLAGS.items():
        f['header_char_' + name] = int(bool(h['characteristics'] & bit))

    #optional header
    o = d['optional_header']
    f['optional_pe32_plus'] = int(o['magic'] == 'PE32_PLUS')
    for k in OPTIONAL_FIELDS:
        f['optional_' + k] = o.get(k, 0)
    f['optional_subsystem_gui'] = int(o['subsystem'] == 'WINDOWS_GUI')
    f['optional_subsystem_cui'] = int(o['subsystem'] == 'WINDOWS_CUI')
    for bit, name in DLL_FLAGS.items():
        f['optional_dll_char_' + name] = int(bool(o['dll_characteristics'] & bit))
    f['optional_checksum_zero'] = int(o.get('checksum', 0) == 0)

    #data directories: tamanho de cada um (0 = ausente)
    dirs = {x['type']: x for x in d['data_directories']}
    for name in DATA_DIRECTORIES:
        f['dd_' + name.lower() + '_size'] = dirs.get(name, {}).get('size', 0)

    #secoes
    secs = d['sections']
    entropies = [s['entropy'] for s in secs if s['entropy'] is not None]
    sizes = [s['size'] for s in secs]
    vsizes = [s['virtual_size'] for s in secs]
    ratios = [s['virtual_size'] / s['size'] for s in secs if s['size'] > 0]
    names = [s['name'].lower() for s in secs]
    f['sections_count'] = len(secs)
    f['sections_entropy_min'], f['sections_entropy_max'], f['sections_entropy_mean'] = stats(entropies)
    f['sections_size_min'], f['sections_size_max'], f['sections_size_mean'] = stats(sizes)
    f['sections_vsize_min'], f['sections_vsize_max'], f['sections_vsize_mean'] = stats(vsizes)
    f['sections_vsize_size_ratio_max'] = max(ratios) if ratios else 0
    f['sections_high_entropy_count'] = sum(1 for e in entropies if e > 7.0)
    f['sections_zero_size_count'] = sum(1 for s in sizes if s == 0)
    f['sections_executable_count'] = sum(1 for s in secs if 'MEM_EXECUTE' in s['characteristics'])
    f['sections_writable_count'] = sum(1 for s in secs if 'MEM_WRITE' in s['characteristics'])
    f['sections_write_execute_count'] = sum(1 for s in secs if 'MEM_WRITE' in s['characteristics']
                                            and 'MEM_EXECUTE' in s['characteristics'])
    f['sections_nonstandard_name_count'] = sum(1 for n in names if n not in STANDARD_SECTIONS)
    f['sections_empty_name_count'] = sum(1 for n in names if n == '')
    for n in ('.text', '.data', '.rdata', '.rsrc', '.reloc', '.tls'):
        f['section_has_' + n.strip('.')] = int(n in names)
    for packer in sorted(set(PACKER_SECTIONS.values())):
        f['packer_' + packer] = int(any(PACKER_SECTIONS.get(n) == packer for n in names))
    #secao que contem o ponto de entrada
    ep = o['addressof_entrypoint']
    ep_sec = next((s for s in secs if s['virtual_address'] <= ep < s['virtual_address'] + max(s['virtual_size'], s['size'])), None)
    f['entrypoint_in_section'] = int(ep_sec is not None)
    f['entrypoint_section_entropy'] = ep_sec['entropy'] if ep_sec and ep_sec['entropy'] is not None else 0
    f['entrypoint_section_writable'] = int(bool(ep_sec) and 'MEM_WRITE' in ep_sec['characteristics'])
    f['entrypoint_section_is_text'] = int(bool(ep_sec) and ep_sec['name'].lower() in ('.text', 'code'))

    #importacoes
    imports = d.get('imports', [])
    libs = {i['name'].lower() for i in imports}
    funcs = {strip_suffix(e['name']) for i in imports for e in i['entries'] if e['name']}
    f['imports_libraries_count'] = len(imports)
    f['imports_functions_count'] = sum(len(i['entries']) for i in imports)
    f['imports_ordinal_count'] = sum(1 for i in imports for e in i['entries'] if not e['name'])
    for lib in LIBRARIES:
        f['lib_' + lib.split('.')[0]] = int(lib in libs)
    for group, apis in APIS.items():
        count = 0
        for api in apis:
            present = int(api in funcs)
            f['api_' + api] = present
            count += present
        f['api_group_' + group + '_count'] = count

    #exportacoes
    export = d.get('export')
    f['has_export'] = int(export is not None)
    f['exports_count'] = len(export['entries']) if export else 0

    #relocacoes
    relocs = d.get('relocations', [])
    f['has_relocations'] = int(bool(relocs))
    f['relocations_blocks_count'] = len(relocs)
    f['relocations_entries_count'] = sum(len(r['entries']) for r in relocs)

    #recursos
    rm = d.get('resources_manager', {})
    tree = d.get('resources_tree', {})
    types = tree.get('childs', [])

    def leaves(node):
        if 'childs' not in node:
            return 1
        return sum(leaves(c) for c in node['childs'])

    f['has_resources'] = int(bool(tree))
    f['resources_types_count'] = len(types)
    f['resources_leaves_count'] = leaves(tree) if tree else 0
    type_ids = {t.get('id') for t in types}
    for rid, name in ((3, 'icon'), (2, 'bitmap'), (4, 'menu'), (5, 'dialog'), (6, 'string'), (10, 'rcdata'),
                      (16, 'version'), (24, 'manifest')):
        f['resource_has_' + name] = int(rid in type_ids)
    f['resources_named_types_count'] = sum(1 for t in types if 'name' in t)
    manifest = rm.get('manifest', '')
    f['has_manifest'] = int(bool(manifest))
    f['manifest_require_admin'] = int('requireAdministrator' in manifest)
    f['manifest_highest_available'] = int('highestAvailable' in manifest)
    version = (rm.get('version') or [{}])[0]
    sfi = version.get('string_file_info', {})
    f['has_version_info'] = int(bool(version))
    f['version_strings_count'] = sum(len(i.get('values', [])) for i in sfi.get('items', []))
    f['icons_count'] = len(rm.get('icons', []))

    #demais estruturas
    f['has_tls'] = int('tls' in d)
    debug = d.get('debug', [])
    f['has_debug'] = int(bool(debug))
    f['debug_entries_count'] = len(debug)
    f['debug_has_codeview'] = int(any(x.get('type') == 'CODEVIEW' for x in debug))
    sigs = d.get('signatures', [])
    f['has_signature'] = int(bool(sigs))
    f['signature_certificates_count'] = sum(len(s.get('certificates', [])) for s in sigs)
    lc = d.get('load_configuration')
    f['has_load_configuration'] = int(lc is not None)
    f['load_config_se_handler_count'] = lc.get('se_handler_count', 0) if lc else 0
    f['load_config_has_security_cookie'] = int(bool(lc and lc.get('security_cookie')))
    f['load_config_has_guard_cf'] = int(bool(lc and lc.get('guard_cf_check_function_pointer')))
    f['has_symbols'] = int('symbols' in d)
    return f


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    folder = sys.argv[1] if len(sys.argv) > 1 else os.path.join(script_dir, '..', 'files', 'extracted-features-lief')
    output = sys.argv[2] if len(sys.argv) > 2 else os.path.join(script_dir, '..', 'files', 'dataset.csv')

    rows = []
    for path in sorted(glob.glob(os.path.join(folder, '*', '*.json'))):
        d = json.load(open(path, encoding='utf-8'))
        row = {'md5': os.path.splitext(os.path.basename(path))[0], 'family': os.path.basename(os.path.dirname(path))}
        row.update(features(d))
        rows.append(row)

    out = open(output, 'w', newline='', encoding='utf-8')
    writer = csv.DictWriter(out, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    for row in rows:
        writer.writerow({k: round(v, 6) if isinstance(v, float) else v for k, v in row.items()})
    out.close()
    print('Amostras: %d | Colunas: %d (md5, family + %d caracteristicas)' % (len(rows), len(rows[0]), len(rows[0]) - 2))
    print('Arquivo: ' + os.path.abspath(output))


if __name__ == '__main__':
    main()
