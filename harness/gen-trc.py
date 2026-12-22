#!/usr/bin/env python3
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
"""Write conf/trc.xml from the package.xml files and the expected results
below. Infrastructure: run it after a package.xml or an expectation
changes, then run scripts/check-ts-xml.py."""
import itertools, os, sys
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(TOP, 'map-agent-ts')
GROUPS = ['host-baseline', 'deployment', 'steer', 'request', 'assoc',
          'dpp', 'wsc', 'qos', 'topology']

A = 'mapagent ended: '
SMASH = 'glibc stack smashing detected'
SERVE = 'the agent stops serving: no answer to a ubus status call'

# The function that reads past the TLV in each count walk (F-11..F-17).
WALK_FUNC = {
    'unassoc': 'handle_unassoc_sta_link_metrics_query',
    'cac': 'agent_get_radio',
    'chan_pref': 'agent_process_channel_pref_tlv',
    'bcn_report': 'agent_process_beacon_metrics_query_tlv',
    'steer_target': 'agent_process_steer_request_tlv',
    'ap_mld': 'mlo_process_ap_mld_config',
    'bsta_mld': 'mlo_process_bsta_mld_config',
}


def expect(group, test, a):
    """Verdicts of one iteration, or [] for PASSED. Every FAILED entry is a
    finding of docs/findings-intake.md on the upstream build."""
    if group == 'host-baseline':
        return HOST.get(test, [])
    if test == 'client_event' and a['sta'] == 'assoc':
        # no fix branch: both builds disconnect the STA (F-19)
        return ['the agent disconnects a STA on a Client Association Event '
                'of a neighbour']
    if a.get('build') != 'vuln':
        return []
    asan = a.get('san') == 'asan'
    if test == 'steer_unknown_bss':
        return [A + 'AddressSanitizer SEGV in agent_process_steer_request_tlv']
    if test == 'steer_mandate':
        # 32 STAs fit the array, but the not-found log reads the MAC address
        # through the list head (F-3); 200 STAs also overflow it (F-2)
        return [A + 'AddressSanitizer SEGV in agent_set_sta_resp']
    if test == 'steer_mandate_stock' and a['n_sta'] != '32':
        return [A + SMASH]
    if test == 'steer_opportunity' and a['n_sta'] != '32':
        return [A + 'AddressSanitizer SEGV in agent_set_sta_resp']
    if test == 'chan_sel' and a['n_tlv'] != '20':
        return [A + 'AddressSanitizer stack-buffer-overflow WRITE in '
                'agent_process_channel_pref_tlv']
    if test == 'topology_ssid' and a['ssid_len'] != '32':
        return [A + 'AddressSanitizer stack-buffer-overflow WRITE in '
                'handle_topology_response']
    if test == 'beacon_elements' and a['n_elem'] != '128':
        return [A + 'AddressSanitizer heap-buffer-overflow WRITE in '
                'agent_add_sta_bcn_req']
    if test in ('count_walk', 'count_walk_ap_mld') and a['count'] == '255':
        return [A + 'AddressSanitizer heap-buffer-overflow READ in '
                + WALK_FUNC[a['walk']]]
    if test == 'assoc_file' and a['n_req'] != '1':
        return [A + 'AddressSanitizer stack-buffer-overflow WRITE in '
                'assoc_ctrl_read_restrictions']
    if test == 'gas_comeback' and a['frame_len'] == '1019':
        return [SERVE]
    if test == 'm2_padding' and a['pad'] == '255':
        return [A + 'AddressSanitizer heap-buffer-overflow READ in '
                'wsc_process_m2']
    if test == 'rule_limit' and a['n'] == '300':
        return ['the agent adds more QoS rules than it reports it supports']
    return []


class Alt:
    """Several expected results of one iteration (a race)."""
    def __init__(self, passed, verdicts):
        self.passed = passed
        self.verdicts = verdicts


# Findings of the host baseline on the lab host (the IUT agent), from the
# run of 2026-12-21: files of the lab distribution, not of the DUT.
HOST = {
    'account_integrity': ['fs.owner: /usr/bin'],
    'fs_perm': ['fs.owner: /usr/bin; fs.setgid: /usr/sbin; '
                'fs.setuid: /usr/bin; fs.setuid: /usr/sbin'],
}


def runs(group):
    root = ET.parse(os.path.join(SUITE, group, 'package.xml')).getroot()
    for run in root.iter('run'):
        script = run.find('script')
        if script is None:
            continue
        name = run.get('name') or script.get('name')
        obj = script.findtext('objective', '').split(' @par')[0].strip()
        obj = obj.rstrip('.')
        args = [(a.get('name'), [v.text for v in a.findall('value')])
                for a in run.findall('arg')]
        yield name, obj, args


def iter_xml(group, test, names, vals, ind):
    a = dict(zip(names, vals))
    v = expect(group, test, a)
    argx = ''.join('<arg name="%s">%s</arg>' % (n, escape(x))
                   for n, x in zip(names, vals))
    if isinstance(v, Alt):
        # A race: each verdict is one expected result, and PASSED is one
        # too when the race may not show in the iteration.
        rx = '<result value="PASSED" />' if v.passed else ''
        rx += ''.join('<result value="FAILED"><verdict>%s</verdict></result>'
                      % escape(x) for x in v.verdicts)
        return ('%s<iter result="%s">%s<notes /><results>%s</results>'
                '</iter>\n' % (ind, 'PASSED' if v.passed else 'FAILED',
                               argx, rx))
    if not v:
        return '%s<iter result="PASSED">%s<notes /></iter>\n' % (ind, argx)
    vx = ''.join('<verdict>%s</verdict>' % escape(x) for x in v)
    return ('%s<iter result="FAILED">%s<notes /><results><result '
            'value="FAILED">%s</result></results></iter>\n'
            % (ind, argx, vx))


def main():
    o = ['<?xml version="1.0" encoding="UTF-8"?>\n<trc_db>\n'
         '  <test name="map-agent-ts" type="package">\n'
         '    <objective>IOPSYS map-agent and ieee1905: 1905 frames '
         'of a LAN neighbour</objective>\n    <notes />\n'
         '    <iter result="PASSED">\n      <notes />\n'
         '      <test name="prologue" type="script">\n'
         '        <objective>Check the agent topology and Docker, make the '
         'DUT network</objective>\n        <notes />\n'
         '        <iter result="PASSED"><notes /></iter>\n      </test>\n'
         '      <test name="epilogue" type="script">\n'
         '        <objective>Remove the DUT network</objective>\n'
         '        <notes />\n        <iter result="PASSED"><notes /></iter>\n'
         '      </test>\n']
    for g in GROUPS:
        o.append('      <test name="%s" type="package">\n        <objective>'
                 '%s</objective>\n        <notes />\n        <iter '
                 'result="PASSED">\n          <notes />\n' % (g, g))
        for name, obj, args in runs(g):
            o.append('          <test name="%s" type="script">\n'
                     '            <objective>%s</objective>\n'
                     '            <notes />\n' % (name, escape(obj)))
            names = [n for n, _ in args]
            for vals in itertools.product(*[v for _, v in args]):
                o.append(iter_xml(g, name, names, vals, ' ' * 12))
            o.append('          </test>\n')
        o.append('        </iter>\n      </test>\n')
    o.append('    </iter>\n  </test>\n</trc_db>\n')
    open(os.path.join(TOP, 'conf', 'trc.xml'), 'w').write(''.join(o))


if __name__ == '__main__':
    sys.exit(main())
