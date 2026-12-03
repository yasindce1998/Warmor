#!/usr/bin/env python3
"""Verify live, audit-mode node self-reports on a dedicated two-node cluster."""

import argparse
import base64
import copy
import datetime
import hashlib
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time


ROOT = pathlib.Path(__file__).resolve().parents[1]
CHART = ROOT / 'deploy/helm/warmor'
RELEASE = 'warmor-receipt-e2e'
AUDIENCE = 'warmor-receipt-e2e.test'
POLICY = 'receipt-e2e'
SNAPSHOT_KEY = 'accepted-sources.json'
SNAPSHOT_SHA = 'warmor.io/accepted-sources-sha256'
MANIFEST_KEY = 'activation-manifest.json'


def run(args, *, data=None, timeout=75):
    return subprocess.run(args, input=data, check=True, text=True, timeout=timeout,
                          stdout=subprocess.PIPE).stdout


def wait(description, check, timeout=300):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            print(f'PASS: {description}', flush=True)
            return result
        time.sleep(2)
    raise RuntimeError(f'timed out: {description}')


def conditions(status):
    return {item['type']: item['status'] for item in status.get('conditions', [])}


def expiry(status):
    return timestamp(status['receiptExpiresAt'])


def timestamp(value):
    return datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))


def active(policy, digest, count):
    status = policy.get('status', {})
    generation = policy['metadata']['generation']
    return (status.get('phase') == 'Active'
            and status.get('acceptedGeneration') == generation
            and status.get('observedGeneration') == generation
            and status.get('publishedDigest') == digest
            and conditions(status).get('Applied') == 'True'
            and conditions(status).get('Ready') == 'True'
            and status.get('nodesApplied') == count
            and bool(status.get('lastApplied')) and bool(status.get('receiptExpiresAt'))
            and expiry(status) > datetime.datetime.now(datetime.timezone.utc))


def image_values(image):
    repository, separator, tag = image.rpartition(':')
    if separator and repository and re.fullmatch(r'[\w][\w.-]{0,127}', tag):
        if '@' not in repository and ':' not in repository.rsplit('/', 1)[-1]:
            return {'repository': repository, 'tag': tag, 'pullPolicy': 'IfNotPresent'}
    raise ValueError('supply an explicitly tagged image, e.g. registry.example/warmor:test-commit')


def exercise(args):
    kube = ['kubectl', '--context', args.context, '--namespace', args.namespace,
            '--request-timeout=15s']
    helm = ['helm', '--kube-context', args.context, '--namespace', args.namespace]

    def k(*command, data=None):
        return run([*kube, *command], data=data)

    def get(kind, *options):
        return json.loads(k('get', kind, *options, '-o', 'json'))

    def policy():
        return get('warmorpolicy', POLICY)

    def publication():
        cm = get('configmap', f'{RELEASE}-effective-policy')
        binaries = cm['binaryData']
        wasm = base64.b64decode(binaries['policy.wasm'], validate=True)
        # The manifest key is committed in data alongside binaryData.policy.wasm.
        raw_manifest = cm.get('data', {}).get(MANIFEST_KEY)
        manifest = json.loads(raw_manifest) if raw_manifest else None
        digest = hashlib.sha256(wasm).hexdigest()
        if digest != cm['metadata']['annotations']['warmor.io/artifact-sha256']:
            raise RuntimeError('published artifact checksum disagrees with actual bytes')
        return digest, manifest

    def receipt(measured_after=None):
        digest, manifest = publication()
        current = policy()
        if not manifest or not active(current, digest, len(args.nodes)):
            return None
        if measured_after and timestamp(current['status']['lastApplied']) <= measured_after:
            return None
        expected_source = {
            'namespace': args.namespace, 'name': POLICY, 'uid': current['metadata']['uid'],
            'generation': current['metadata']['generation'],
        }
        if (manifest['digest'] != digest or manifest['sources'] != [expected_source]
                or manifest['posture'] != {'audit': True, 'learning': False,
                                           'lsmEnforcement': False, 'defaultDenyRequested': False}):
            raise RuntimeError('manifest does not bind the expected source and audit posture')
        return digest, manifest['publicationEpoch']

    daemon_image = image_values(args.daemon_image)
    controller_image = image_values(args.controller_image)
    nodes = get('nodes')['items']
    if (sorted(node['metadata']['name'] for node in nodes) != sorted(args.nodes)
            or not all(node['status']['nodeInfo']['operatingSystem'] == 'linux'
                       and node['status']['nodeInfo']['architecture'] == 'amd64'
                       and conditions(node['status']).get('Ready') == 'True'
                       for node in nodes)):
        raise RuntimeError('use a dedicated cluster with exactly the two specified Ready Linux AMD64 nodes')
    if k('get', 'namespace', args.namespace, '--ignore-not-found', '-o', 'name').strip():
        raise RuntimeError('test namespace must not already exist')
    if k('get', 'crd', 'warmorpolicies.warmor.io', '--ignore-not-found', '-o', 'name').strip():
        raise RuntimeError('test cluster must not already have the WarmorPolicy CRD')

    info = {node['metadata']['name']: {key: node['status']['nodeInfo'][key]
            for key in ('kernelVersion', 'containerRuntimeVersion', 'kubeletVersion')}
            for node in nodes}
    print(json.dumps({'nodes': info, 'daemonImage': args.daemon_image,
                      'controllerImage': args.controller_image}, sort_keys=True), flush=True)
    old_crd = args.previous_chart / 'crds/warmorpolicy-crd.yaml'
    new_crd = CHART / 'crds/warmorpolicy-crd.yaml'
    if not old_crd.is_file() or not (args.previous_chart / 'Chart.yaml').is_file():
        raise ValueError('--previous-chart must point to the unpacked pre-receipt Warmor chart')
    k('create', 'namespace', args.namespace)
    try:
        k('apply', '-f', str(old_crd))
        k('wait', '--for=condition=Established', 'crd/warmorpolicies.warmor.io', '--timeout=60s')

        def has_receipt_schema():
            versions = get('crd', 'warmorpolicies.warmor.io')['spec']['versions']
            version = next(item for item in versions if item['name'] == 'v1alpha1')
            properties = version['schema']['openAPIV3Schema']['properties']['status']['properties']
            return 'receiptExpiresAt' in properties

        if has_receipt_schema():
            raise ValueError('--previous-chart must have the pre-receipt status schema')
        k('apply', '-f', '-', data=json.dumps({
            'apiVersion': 'warmor.io/v1alpha1', 'kind': 'WarmorPolicy', 'metadata': {'name': POLICY},
            'spec': {'name': POLICY, 'version': 1, 'defaultAction': 'allow', 'rules': [{
                'name': 'audit-receipt-marker', 'event': 'process', 'action': 'audit',
                'conditions': {'all': [{'path': {'eq': '/var/tmp/warmor-receipt-marker'}}]},
                'reason': 'dedicated live receipt acceptance test',
            }]},
        }))
        values = {'fullnameOverride': RELEASE, 'image': daemon_image,
                  'controller': {'enabled': True, 'image': controller_image}}

        def install_chart(chart):
            run([*helm, 'upgrade', '--install', RELEASE, str(chart), '--values', '-',
                  '--wait', '--timeout', '5m'], data=json.dumps(values), timeout=330)

        def patch(kind, name, changes):
            k('patch', kind, name, '--type=merge', '-p', json.dumps(changes))

        install_chart(args.previous_chart)

        def published_only():
            status = policy().get('status', {})
            return (status.get('phase') == 'Published' and conditions(status).get('Published') == 'True'
                    and conditions(status).get('Applied') == 'Unknown'
                    and not status.get('receiptExpiresAt'))

        wait('default install reports publication with Applied=Unknown', published_only)
        old_policy = policy()['metadata']
        k('apply', '-f', str(new_crd))
        wait('new CRD status schema is installed', has_receipt_schema)
        migrated_policy = policy()['metadata']
        if any(migrated_policy[key] != old_policy[key] for key in ('uid', 'generation')):
            raise RuntimeError('CRD migration changed existing policy identity')
        print('PASS: additive CRD upgrade retained the existing policy', flush=True)
        provision_tls(k, args.namespace)
        values['controller']['nodeReceipts'] = {
            'enabled': True, 'audience': AUDIENCE, 'tlsSecretName': 'receipt-e2e-server',
            'caConfigMapName': 'receipt-e2e-ca', 'requiredNodes': args.nodes, 'maxAge': '30s',
        }
        if args.host_network_source_cidr:
            values['controller']['nodeReceipts']['hostNetworkSourceCIDRs'] = args.host_network_source_cidr
        install_chart(CHART)
        baseline = wait('both real daemon pods submit fresh exact-publication receipts', receipt)
        print(f'artifact digest={baseline[0]} publication epoch={baseline[1]}', flush=True)

        daemon_selector = f'app.kubernetes.io/instance={RELEASE},component=daemon'

        def daemon_pods():
            return get('pods', '-l', daemon_selector)['items']

        if sorted(item['spec']['nodeName'] for item in daemon_pods()) != sorted(args.nodes):
            raise RuntimeError('expected one daemon pod per test node')
        pods = get('pods', '-l', f'app.kubernetes.io/instance={RELEASE}')['items']
        print(json.dumps({'runningImages': [
            {'node': pod['spec']['nodeName'], 'component': container['name'], 'imageID': container['imageID']}
            for pod in pods for container in pod['status']['containerStatuses']
        ]}, sort_keys=True), flush=True)
        # Empty selector must move this desired generation to Pending and cannot
        # inherit Applied even while the previous node-wide contribution is retained.
        patch('warmorpolicy', POLICY, {'spec': {'selector': {}}})

        def pending():
            current = policy()
            status = current.get('status', {})
            return (status.get('phase') == 'Pending'
                    and status.get('observedGeneration') == current['metadata']['generation']
                    and status.get('acceptedGeneration', 0) < current['metadata']['generation']
                    and conditions(status).get('Applied') == 'Unknown'
                    and not status.get('receiptExpiresAt') and publication()[0] == baseline[0])

        wait('selector remains Pending; retained node-wide digest cannot acknowledge it', pending)
        patch('warmorpolicy', POLICY, {'spec': {'selector': None}})

        def new_generation(previous):
            result = receipt()
            if result and result[1] != previous[1]:
                if result[0] != previous[0]:
                    raise RuntimeError('byte-identical policy input did not retain artifact digest')
                return result

        restored = wait('same policy bytes with an accepted new generation obtain a new epoch and fresh receipts',
                        lambda: new_generation(baseline))

        # The CRD preserves condition fields, but the controller must reject an
        # unknown operator and keep publishing the last accepted generation.
        rules = policy()['spec']['rules']
        invalid_rules = copy.deepcopy(rules)
        invalid_rules[0]['conditions']['all'][0]['path'] = {'notAnOperator': '/invalid'}
        patch('warmorpolicy', POLICY, {'spec': {'rules': invalid_rules}})

        def invalid_edit():
            current = policy()
            status = current.get('status', {})
            return (status.get('phase') == 'Error'
                    and status.get('observedGeneration') == current['metadata']['generation']
                    and status.get('acceptedGeneration') == current['metadata']['generation'] - 1
                    and conditions(status).get('Validated') == 'False'
                    and conditions(status).get('Published') == 'True'
                    and conditions(status).get('Applied') == 'Unknown'
                    and not status.get('receiptExpiresAt'))

        wait('invalid desired generation cannot inherit Applied', invalid_edit)
        digest, manifest = publication()
        if not manifest or (digest, manifest['publicationEpoch']) != restored:
            raise RuntimeError('invalid edit changed the last known good publication')
        patch('warmorpolicy', POLICY, {'spec': {'rules': rules}})
        restored = wait('corrected policy obtains fresh receipts with a new epoch',
                        lambda: new_generation(restored))

        deployment = f'{RELEASE}-controller'
        controller_selector = f'app.kubernetes.io/instance={RELEASE},component=controller'
        k('scale', 'deployment', deployment, '--replicas=0')
        wait('controller pod has stopped', lambda: not get('pods', '-l', controller_selector)['items'])
        # Stored status can outlive the controller. Demonstrate why clients must
        # check the expiry using their own clock even if Applied remains True.
        def stored_status_expired():
            current = policy()
            status = current['status']
            return (conditions(status).get('Applied') == 'True'
                    and bool(status.get('receiptExpiresAt'))
                    and expiry(status) <= datetime.datetime.now(datetime.timezone.utc)
                    and not active(current, restored[0], len(args.nodes)))

        wait('stored Applied=True is unusable after its expiry during controller downtime',
             stored_status_expired, timeout=65)
        restart_started = datetime.datetime.now(datetime.timezone.utc)
        k('scale', 'deployment', deployment, '--replicas=1')
        wait('controller restart recovers the durable publication epoch and receipt quorum',
             lambda: receipt(restart_started) == restored)
        victim = next(item for item in daemon_pods() if item['spec']['nodeName'] == args.nodes[-1])
        # Deliberately keep one required node out of the DaemonSet so an absent
        # pod cannot be hidden by fast kubelet replacement. Keep the roster fixed.
        hostname_label = 'kubernetes.io/hostname'
        retained_host = get('node', args.nodes[0])['metadata']['labels'][hostname_label]

        def constrain_daemons(hostname):
            patch('daemonset', RELEASE, {'spec': {'template': {
                'spec': {'nodeSelector': {hostname_label: hostname}},
            }}})

        constrain_daemons(retained_host)
        try:
            wait('required daemon is absent on the second node',
                 lambda: all(p['spec']['nodeName'] != args.nodes[-1] for p in daemon_pods()))

            def incomplete_roster():
                current = policy()
                status = current.get('status', {})
                return (status.get('phase') == 'Published'
                        and conditions(status).get('Applied') == 'Unknown'
                        and status.get('nodesApplied', 0) < len(args.nodes)
                        and not active(current, restored[0], len(args.nodes)))

            wait('controller withdraws Applied for the incomplete required roster', incomplete_roster)
        finally:
            replacement_started = datetime.datetime.now(datetime.timezone.utc)
            constrain_daemons(None)

        def replaced():
            return any(item['spec']['nodeName'] == args.nodes[-1]
                       and item['metadata']['uid'] != victim['metadata']['uid']
                       and conditions(item.get('status', {})).get('Ready') == 'True'
                       for item in daemon_pods())

        wait('daemon replacement on the second node reaches Ready', replaced)
        wait('fresh receipt quorum recovers after replacing the daemon pod',
             lambda: receipt(replacement_started) == restored)

        def effective_configmap():
            return get('configmap', f'{RELEASE}-effective-policy')

        # This is a ConfigMap recovery drill in the same cluster with the same
        # policy UID. It is not a Kubernetes datastore or fleet restore.
        saved = effective_configmap()
        cm_name = saved['metadata']['name']
        accepted_snapshot = saved['data'][SNAPSHOT_KEY]
        if hashlib.sha256(accepted_snapshot.encode()).hexdigest() != saved['metadata']['annotations'][SNAPSHOT_SHA]:
            raise RuntimeError('backup source snapshot checksum mismatch')
        with tempfile.TemporaryDirectory(prefix='warmor-receipt-backup-') as tmp:
            backup = pathlib.Path(tmp) / 'effective-policy.json'
            backup.write_text(json.dumps(saved))
            patch('warmorpolicy', POLICY, {'spec': {'rules': invalid_rules}})
            wait('invalid desired generation retains the source to be restored', invalid_edit)
            patch('configmap', cm_name, {'data': {SNAPSHOT_KEY: '{}'}})

            def snapshot_unavailable():
                current = policy()
                status = current.get('status', {})
                return (status.get('observedGeneration') == current['metadata']['generation']
                        and conditions(status).get('Applied') == 'Unknown'
                        and any(c['type'] == 'Published' and c['status'] == 'False'
                                and c['reason'] == 'SnapshotUnavailable' for c in status.get('conditions', [])))

            wait('corrupt snapshot blocks publishing without rewriting the artifact', snapshot_unavailable)
            corrupt = effective_configmap()
            if (corrupt['binaryData'] != saved['binaryData'] or corrupt['data'][SNAPSHOT_KEY] != '{}'
                    or corrupt['data'][MANIFEST_KEY] != saved['data'][MANIFEST_KEY]):
                raise RuntimeError('snapshot failure rewrote the publication')

            k('scale', 'deployment', deployment, '--replicas=0')
            wait('single controller writer is stopped for restore',
                 lambda: not get('pods', '-l', controller_selector)['items'])
            recovered = json.loads(backup.read_text())
            recovered['data'].pop(MANIFEST_KEY)  # Do not reintroduce the old receipt epoch.
            recovered['metadata']['resourceVersion'] = effective_configmap()['metadata']['resourceVersion']
            recovered['metadata'].pop('managedFields', None)
            k('replace', '-f', '-', data=json.dumps(recovered))
            k('scale', 'deployment', deployment, '--replicas=1')

            def retained_backup():
                cm = effective_configmap()
                raw = cm['data'].get(MANIFEST_KEY)
                if not raw or not invalid_edit():
                    return None
                manifest = json.loads(raw)
                previous = json.loads(saved['data'][MANIFEST_KEY])
                if (cm['binaryData'] == saved['binaryData'] and cm['data'][SNAPSHOT_KEY] == accepted_snapshot
                        and manifest['digest'] == restored[0] and manifest['sources'] == previous['sources']
                        and manifest['publicationEpoch'] != restored[1]):
                    return manifest['publicationEpoch']

            restored_epoch = wait('restart restores exact accepted source and artifact with a new epoch', retained_backup)
            correction_started = datetime.datetime.now(datetime.timezone.utc)
            patch('warmorpolicy', POLICY, {'spec': {'rules': rules}})

            def corrected_after_restore():
                result = receipt(correction_started)
                return result and result[0] == restored[0] and result[1] not in (restored[1], restored_epoch)

            wait('corrected desired generation gets fresh two-node receipts after restore', corrected_after_restore)
    except (RuntimeError, ValueError, subprocess.SubprocessError):
        for command in (
            ('get', 'deployments,daemonsets,pods', '-o', 'wide'),
            ('get', 'events', '--sort-by=.metadata.creationTimestamp'),
            ('logs', '-l', f'app.kubernetes.io/instance={RELEASE}', '--all-containers=true',
             '--tail=25', '--prefix=true'),
        ):
            try:
                print(k(*command), file=sys.stderr, end='')
            except subprocess.SubprocessError:
                pass  # Preserve the original failure if diagnostics are unavailable.
        raise
    finally:
        if args.retain:
            print(f'Retained namespace {args.namespace} for inspection', flush=True)
        else:
            try:
                run([*helm, 'uninstall', RELEASE, '--ignore-not-found', '--timeout', '60s'], timeout=75)
            finally:
                try:
                    k('delete', 'namespace', args.namespace, '--wait=true', '--timeout=60s')
                finally:
                    # The test refuses an existing CRD before making changes.
                    k('delete', 'crd', 'warmorpolicies.warmor.io', '--ignore-not-found',
                      '--wait=true', '--timeout=60s')


def provision_tls(kube, namespace):
    dns = f'{RELEASE}-controller-receipts.{namespace}.svc'
    with tempfile.TemporaryDirectory(prefix='warmor-kube-tls-') as tmp:
        directory = pathlib.Path(tmp)
        ca_key, ca_cert = directory / 'ca.key', directory / 'ca.crt'
        tls_key, tls_cert = directory / 'tls.key', directory / 'tls.crt'
        csr, extensions = directory / 'tls.csr', directory / 'tls.ext'
        extensions.write_text(f'subjectAltName=DNS:{dns}\nextendedKeyUsage=serverAuth\n')
        run(['openssl', 'req', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '1',
             '-subj', '/CN=Warmor receipt E2E CA', '-keyout', str(ca_key), '-out', str(ca_cert)])
        run(['openssl', 'req', '-new', '-newkey', 'ed25519', '-nodes', '-subj', f'/CN={dns}',
             '-keyout', str(tls_key), '-out', str(csr)])
        run(['openssl', 'x509', '-req', '-in', str(csr), '-CA', str(ca_cert), '-CAkey', str(ca_key),
             '-CAcreateserial', '-days', '1', '-extfile', str(extensions), '-out', str(tls_cert)])
        kube('create', 'secret', 'tls', 'receipt-e2e-server', '--cert', str(tls_cert), '--key', str(tls_key))
        kube('create', 'configmap', 'receipt-e2e-ca', '--from-file', f'ca.crt={ca_cert}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context', required=True)
    parser.add_argument('--namespace', default=RELEASE)
    parser.add_argument('--nodes', nargs=2, required=True, metavar=('NODE_A', 'NODE_B'))
    parser.add_argument('--daemon-image', required=True)
    parser.add_argument('--controller-image', required=True)
    parser.add_argument('--previous-chart', type=pathlib.Path, required=True,
                        help='unpacked pre-receipt Warmor chart (see the live acceptance documentation)')
    parser.add_argument('--host-network-source-cidr', action='append', default=[],
                        help='observed host-network source as /32 or /128; repeat per address if needed')
    parser.add_argument('--dedicated-test-cluster', action='store_true', required=True)
    parser.add_argument('--retain', action='store_true', help='keep the test release and namespace')
    args = parser.parse_args()
    for source in args.host_network_source_cidr:
        try:
            network = ipaddress.ip_network(source)
            if '/' not in source or network.num_addresses != 1:
                raise ValueError('expected a single-address CIDR with an explicit prefix')
        except ValueError as err:
            parser.error(f'invalid --host-network-source-cidr: {err}')
    if not re.fullmatch(r'[a-z]([-a-z0-9]{0,61}[a-z0-9])?', args.namespace) or args.namespace in {
        'default', 'kube-system', 'kube-public', 'kube-node-lease',
    }:
        parser.error('use a dedicated test namespace')
    exercise(args)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, ValueError, subprocess.SubprocessError) as err:
        print(f'FAIL: {err}', file=sys.stderr)
        sys.exit(1)
