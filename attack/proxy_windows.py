"""Aggregate one complete UTC ten-minute batch of enriched proxy transactions."""
import json
import sys
from collections import defaultdict

LIMIT = 100 * 1024 * 1024


def aggregate(events, start):
    if type(start) is not int or start < 0 or start % 600:
        raise ValueError('Expected a ten-minute aligned Unix start time')
    groups = defaultdict(list)
    for row in events:
        timestamp = row['Timestamp']
        if type(timestamp) is not int or not start <= timestamp < start + 600:
            raise ValueError('Transaction outside batch')
        client, service = (row[k].strip().lower().rstrip('.') for k in ('Client', 'Service'))
        if not client or not service:
            raise ValueError('Missing client or service')
        groups[client, service].append(row)
    for (client, service), rows in groups.items():
        base = dict(Timestamp=start+599, Client=client, Service=service)
        reads = defaultdict(set)
        other = 0
        minutes = set()
        sent = received = 0
        for row in rows:
            minute = row['Timestamp'] // 60
            if row.get('Kind') == 'http':
                if row.get('Method') != 'GET' or row.get('RequestBodyBytes') != 0:
                    other += 1
                    continue
                status = row.get('Status')
                resource = row.get('ResourceId')
                if (row.get('Role') == 'confirmed_tasking' and resource and
                        type(status) is int and 200 <= status < 300 and
                        row.get('ResponseBodyBytes', 0) > 0):
                    reads[resource].add(minute)
            else:
                other += 1
            if (row.get('Kind') == 'flow' and row.get('Role') == 'residential_relay'
                    and row.get('Approval') == 'unapproved'):
                up, down = row['SentBytes'], row['ReceivedBytes']
                if any(type(x) is not int or x < 0 for x in (up, down)):
                    raise ValueError('Invalid byte delta')
                if up and down:
                    minutes.add(minute)
                    sent += up
                    received += down
        for resource, active in reads.items():
            if not other and len(active) >= 5:
                yield dict(base, EventType='ServiceReadWindow', ResourceId=resource,
                           Role='confirmed_tasking', OtherRequests='0', RepeatedReads='true',
                           ActiveMinutes=str(len(active)))
        if len(minutes) >= 5 and min(sent, received) >= LIMIT:
            yield dict(base, EventType='RelayTrafficWindow', Role='residential_relay',
                       Approval='unapproved', BidirectionalVolume='high',
                       SentBytes=sent, ReceivedBytes=received, ActiveMinutes=str(len(minutes)))


if __name__ == '__main__':
    rows = (json.loads(line) for line in sys.stdin if line.strip())
    for result in aggregate(rows, int(sys.argv[1])):
        print(json.dumps(result))
