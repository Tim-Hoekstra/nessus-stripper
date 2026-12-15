import argparse
import glob
import xml.etree.ElementTree as ET
import os
import sys

__version__ = "0.1.0"

DEFAULT_OUTPUT = "nessus_stripped.nessus"

# Nessus uses this for compliance data; register it so it round-trips as cm: not ns0:
ET.register_namespace('cm', 'http://www.nessus.org/cm')

# Host properties that carry the scan time, best first. Unix epoch seconds.
TIMESTAMP_TAGS = ('HOST_START_TIMESTAMP', 'HOST_END_TIMESTAMP')

# Tags describing when/how this particular scan ran. When a newer record wins these follow it,
# so the merged host reports the scan that actually produced its data.
SCAN_TIME_TAGS = {'HOST_START', 'HOST_END', 'HOST_START_TIMESTAMP', 'HOST_END_TIMESTAMP'}


def item_key(item):
    """Identity of a finding within a host. Two items matching on all three are the same finding."""
    return (item.get('pluginID'), item.get('port'), item.get('protocol'))


def host_timestamp(host):
    """When this host was scanned, as Unix epoch seconds. 0 if absent, so any dated record wins."""
    props = host.find('HostProperties')
    if props is None:
        return 0
    tags = {t.get('name'): t.text for t in props.findall('tag')}
    for name in TIMESTAMP_TAGS:
        try:
            return int(tags[name])
        except (KeyError, TypeError, ValueError):
            continue
    return 0


def group_items(host):
    """Group a host's findings by key. Nessus can legitimately emit several items sharing one
    key - e.g. two Service Detection results for the same port - so a key maps to a list."""
    groups = {}
    for item in host.findall('ReportItem'):
        groups.setdefault(item_key(item), []).append(item)
    return groups


def index_items(host, timestamp):
    """Index a host's findings as {key: [timestamp, [elements]]} so we can compare ages later."""
    return {key: [timestamp, items] for key, items in group_items(host).items()}


def merge_host(existing, existing_items, existing_ts, incoming, incoming_ts):
    """Union incoming findings into an existing host, newest data winning on conflict.

    All items sharing a key are treated as one unit: a newer scan's group replaces the older
    scan's group wholesale, so multiple same-key items survive intact.

    existing_items is mutated in place. Returns (added, refreshed, kept_existing).
    """
    added = refreshed = kept = 0

    for key, items in group_items(incoming).items():
        current = existing_items.get(key)

        if current is None:
            existing.extend(items)
            existing_items[key] = [incoming_ts, items]
            added += len(items)
        elif incoming_ts > current[0]:
            # Same finding, fresher scan - swap the whole group for the newer detail
            for old in current[1]:
                existing.remove(old)
            existing.extend(items)
            existing_items[key] = [incoming_ts, items]
            refreshed += len(items)
        else:
            kept += len(items)

    merge_host_properties(existing, incoming, newer=incoming_ts > existing_ts)
    return added, refreshed, kept


def merge_host_properties(existing, incoming, newer):
    """Fill in missing HostProperties tags. If the incoming record is newer it also wins conflicts."""
    incoming_props = incoming.find('HostProperties')
    if incoming_props is None:
        return

    existing_props = existing.find('HostProperties')
    if existing_props is None:
        existing.insert(0, incoming_props)
        return

    current = {t.get('name'): t for t in existing_props.findall('tag')}
    for tag in incoming_props.findall('tag'):
        name = tag.get('name')
        if name not in current:
            existing_props.append(tag)
        elif newer and (name in SCAN_TIME_TAGS or current[name].text != tag.text):
            existing_props.remove(current[name])
            existing_props.append(tag)
            current[name] = tag


def severity_levels(host):
    """How many distinct severity levels this host reported.

    Mirrors the <ul> of severity buckets in the Nessus web UI: one <li> per level present.
    """
    return {i.get('severity', '0') for i in host.findall('ReportItem')}


def is_dead(host, max_levels, max_findings):
    """A host with almost nothing to say - responded to discovery and little else.

    Equivalent to the browser-console rule: a single severity bucket whose count is small.
    """
    levels = severity_levels(host)
    return len(levels) <= max_levels and len(host.findall('ReportItem')) <= max_findings


def real_findings(host):
    return sum(1 for i in host.findall('ReportItem') if i.get('severity', '0') != '0')


def parse_args():
    parser = argparse.ArgumentParser(
        prog='nessus-stripper',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            'Merge Nessus .nessus exports into one file.\n\n'
            'Hosts found in several scans are combined rather than replaced: findings are\n'
            'unioned on (pluginID, port, protocol), and where two scans report the same\n'
            'finding the more recent scan wins, judged by each host\'s HOST_START_TIMESTAMP.'),
        epilog=(
            'Pruning dead hosts\n'
            '------------------\n'
            '  --prune removes hosts that reported almost nothing - the ones that answered\n'
            '  discovery and little else. This is the scripted equivalent of selecting them\n'
            '  in the Nessus web UI and hitting delete.\n\n'
            '  A host is pruned when it spans LEVELS severity levels OR FEWER, and holds\n'
            '  FINDINGS findings OR FEWER. Both thresholds are inclusive upper bounds - a\n'
            '  host is dead if it falls at or below them. Both are yours to set; not every\n'
            '  engagement looks the same.\n\n'
            '  The defaults (1 level, 2 findings) mean "one severity bucket holding no more\n'
            '  than two findings", the same test as dataCount <= 2 in the browser console.\n'
            '  Raise FINDINGS to prune more aggressively: --prune 1 5 drops hosts with up to\n'
            '  five informational findings.\n\n'
            '  Hosts holding a real finding are never pruned unless you pass\n'
            '  --prune-with-findings, however loose the thresholds get.\n\n'
            'Examples\n'
            '--------\n'
            '  nessus-stripper                            merge only\n'
            '  nessus-stripper --prune                    prune at the defaults (1 level, 2 findings)\n'
            '  nessus-stripper --prune 1 2                same, stated explicitly\n'
            '  nessus-stripper --prune 2 5                looser: 2 levels, up to 5 findings\n'
            '  nessus-stripper --prune 1 3 --dry-run      preview without removing\n'
            '  nessus-stripper --prune --max-findings 5   equivalent long form\n'
            '  nessus-stripper --prune -o client.nessus   write somewhere else\n'))

    parser.add_argument('--version', action='version',
                        version=f'%(prog)s {__version__}')
    parser.add_argument('-o', '--output', default=DEFAULT_OUTPUT, metavar='FILE',
                        help=f'output file (default: {DEFAULT_OUTPUT})')
    parser.add_argument('--prune', nargs='*', type=int, default=None,
                        metavar='LEVELS FINDINGS',
                        help='remove hosts that reported almost nothing. Optionally give the two '
                             'thresholds inline, e.g. --prune 1 2 (same as '
                             '--severity-levels 1 --max-findings 2)')
    parser.add_argument('--max-findings', type=int, default=2, metavar='N',
                        help='prune hosts holding N findings OR FEWER (default: 2)')
    parser.add_argument('--severity-levels', type=int, default=1, metavar='N',
                        help='prune hosts spanning N severity levels OR FEWER (default: 1)')
    parser.add_argument('--prune-with-findings', action='store_true',
                        help='also prune hosts holding real (non-informational) findings')
    parser.add_argument('--dry-run', action='store_true',
                        help='with --prune, report what would be removed but write the unpruned file')

    args = parser.parse_args()

    # --prune may carry the thresholds inline: --prune LEVELS FINDINGS
    args.prune_dead = args.prune is not None
    if args.prune:
        if len(args.prune) != 2:
            parser.error('--prune takes either no values or exactly two: '
                         'LEVELS FINDINGS (e.g. --prune 1 2)')
        args.severity_levels, args.max_findings = args.prune

    if args.max_findings < 0 or args.severity_levels < 1:
        parser.error('--max-findings must be >= 0 and --severity-levels must be >= 1')
    if args.dry_run and not args.prune_dead:
        parser.error('--dry-run only applies to --prune')
    return args


def main():
    args = parse_args()
    run(args)


def run(args):
    OUTPUT_FILE = args.output

    # Find all .nessus files recursively, excluding our own output from a previous run
    output_path = os.path.abspath(OUTPUT_FILE)
    nessus_files = sorted(
        f for f in glob.glob('**/*.nessus', recursive=True)
        if os.path.abspath(f) != output_path
    )

    if not nessus_files:
        print("No .nessus files found in the workspace.")
        sys.exit(1)

    print(f"Found {len(nessus_files)} .nessus files:")
    for file in nessus_files:
        print(f"  - {file}")

    # Parse the first file as the base. Its Policy block and Report name carry into the output.
    print(f"\nUsing {nessus_files[0]} as base file...")
    base_tree = ET.parse(nessus_files[0])
    base_root = base_tree.getroot()

    report_elem = base_root.find("Report")
    if report_elem is None:
        print("Error: No Report element found in base file.")
        sys.exit(1)

    # Index hosts by name. A dict rather than an XPath lookup, so names containing quotes are safe.
    hosts = {}          # name -> ReportHost element
    host_ts = {}        # name -> timestamp of the newest record merged into it
    host_items = {}     # name -> {item_key: [timestamp, element]}
    undated_hosts = 0

    for report_host in report_elem.findall("ReportHost"):
        name = report_host.get("name")
        if not name:
            continue
        ts = host_timestamp(report_host)
        if not ts:
            undated_hosts += 1

        if name in hosts:
            # Same host twice in the base file - fold it into the first occurrence
            merge_host(hosts[name], host_items[name], host_ts[name], report_host, ts)
            host_ts[name] = max(host_ts[name], ts)
            report_elem.remove(report_host)
        else:
            hosts[name] = report_host
            host_ts[name] = ts
            host_items[name] = index_items(report_host, ts)

    print(f"Base file contains {len(hosts)} unique hosts.")

    total_added = total_refreshed = 0
    skipped_files = []

    # Merge all other files. Findings are unioned into existing hosts; on conflict the newer scan wins.
    for nessus_file in nessus_files[1:]:
        print(f"\nMerging {nessus_file}...")
        new_hosts = merged_hosts = added_items = refreshed_items = kept_items = 0

        try:
            source_report = None

            # iterparse keeps peak memory to one host at a time rather than a second full document
            for event, el in ET.iterparse(nessus_file, events=('start', 'end')):
                if event == 'start':
                    if el.tag == 'Report' and source_report is None:
                        source_report = el
                    continue

                if el.tag != 'ReportHost':
                    continue

                name = el.get('name')
                if name:
                    ts = host_timestamp(el)
                    if not ts:
                        undated_hosts += 1

                    if name not in hosts:
                        report_elem.append(el)
                        hosts[name] = el
                        host_ts[name] = ts
                        host_items[name] = index_items(el, ts)
                        new_hosts += 1
                    else:
                        gained, fresher, kept = merge_host(
                            hosts[name], host_items[name], host_ts[name], el, ts)
                        host_ts[name] = max(host_ts[name], ts)
                        added_items += gained
                        refreshed_items += fresher
                        kept_items += kept
                        merged_hosts += 1

                # Drop processed hosts from the source tree. Elements we kept are referenced
                # by the base tree and survive this.
                if source_report is not None:
                    source_report.clear()

            if source_report is None:
                print(f"  Warning: No Report element found in {nessus_file}, skipping.")
                skipped_files.append(nessus_file)
                continue

            print(f"  Added {new_hosts} new hosts, merged into {merged_hosts} existing hosts.")
            print(f"  Gained {added_items} new findings, refreshed {refreshed_items} with newer data, "
                  f"kept {kept_items} already-current.")
            total_added += added_items
            total_refreshed += refreshed_items

        except Exception as e:
            print(f"  Error parsing {nessus_file}: {e}")
            skipped_files.append(nessus_file)

    # Identify hosts that reported almost nothing. Always counted so the number is visible even
    # without --prune-dead; only removed when asked.
    dead = [n for n, h in hosts.items() if is_dead(h, args.severity_levels, args.max_findings)]
    protected = [n for n in dead if real_findings(hosts[n]) > 0]
    if not args.prune_with_findings:
        dead = [n for n in dead if n not in set(protected)]

    if dead:
        print(f"\nDead hosts (<={args.severity_levels} severity level(s), "
              f"<={args.max_findings} findings): {len(dead)} of {len(hosts)}")
        if protected and not args.prune_with_findings:
            kept_findings = sum(real_findings(hosts[n]) for n in protected)
            print(f"  Protected {len(protected)} host(s) holding {kept_findings} real finding(s) "
                  f"- pass --prune-with-findings to drop them too.")

        if args.prune_dead and not args.dry_run:
            for name in dead:
                report_elem.remove(hosts[name])
                del hosts[name]
            print(f"  Removed. {len(hosts)} hosts remain.")
        elif args.prune_dead and args.dry_run:
            print(f"  DRY RUN - nothing removed. {len(hosts) - len(dead)} hosts would remain.")
        else:
            print("  Not removed. Pass --prune to drop them.")

    # ElementTree drops namespace declarations it sees no elements using, so put the compliance
    # one back the way Nessus emits it.
    if 'xmlns:cm' not in report_elem.attrib:
        report_elem.set('xmlns:cm', 'http://www.nessus.org/cm')

    print(f"\nWriting merged file to {OUTPUT_FILE}...")
    base_tree.write(OUTPUT_FILE, encoding='utf-8', xml_declaration=True)

    total_items = sum(len(h.findall('ReportItem')) for h in hosts.values())
    real_items = sum(
        1 for h in hosts.values()
        for i in h.findall('ReportItem')
        if i.get('severity', '0') != '0'
    )

    print(f"Successfully merged {len(nessus_files)} files into {OUTPUT_FILE}")
    print(f"Total unique hosts: {len(hosts)}")
    print(f"Total findings: {total_items} ({real_items} non-informational)")
    print(f"  {total_added} merged in from other files, {total_refreshed} refreshed with newer data")

    if undated_hosts:
        print(f"\nNote: {undated_hosts} host record(s) had no scan timestamp and were treated as "
              f"oldest. Any dated record wins over them.")

    if skipped_files:
        print(f"\nWARNING: {len(skipped_files)} file(s) were skipped and are NOT in the output:")
        for f in skipped_files:
            print(f"  - {f}")
        sys.exit(1)


if __name__ == '__main__':
    main()
