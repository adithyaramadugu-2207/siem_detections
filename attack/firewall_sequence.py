"""Convert sorted TCP firewall decisions on stdin (JSONL) to candidate sequences."""
import json
import sys
from collections import deque
from ipaddress import ip_address


def sequences(events):
    histories = {}
    expiry = deque()
    previous = -1
    for row in events:
        now = row['Timestamp']
        if type(now) is not int or now < previous:
            raise ValueError('Expected nondecreasing Unix seconds')
        previous = now
        while expiry and expiry[0][0] < now - 60:
            stamp, old = expiry.popleft()
            if old in histories and histories[old][-1][0] == stamp:
                del histories[old]
        if row['Protocol'] != 'TCP':
            continue
        sensor = row['Sensor']
        port = row['DestinationPort']
        if not sensor or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('Missing sensor or invalid destination port')
        src, dst = (str(ip_address(row[k])) for k in ('SourceIp', 'DestinationIp'))
        key = sensor, src, dst
        action = row['Action']
        if action == 'BLOCK':
            histories.setdefault(key, deque(maxlen=4)).append((now, port))
            expiry.append((now, key))
            continue
        blocked = histories.pop(key, ())
        if action != 'ALLOW' or len(blocked) != 4:
            continue
        times, ports = zip(*blocked)
        if (ports[0] == port and len(set(ports)) == 4 and now - times[0] <= 60
                and all(a < b for a, b in zip(times, times[1:] + (now,)))):
            yield dict(EventType='FirewallPortSequence', Timestamp=now, Sensor=sensor,
                       SourceIp=src, DestinationIp=dst, DestinationPort=port,
                       FinalAction=action, PriorAction='BLOCK', Window='60s',
                       DistinctIntermediatePorts='3')


if __name__ == '__main__':
    for candidate in sequences(json.loads(line) for line in sys.stdin if line.strip()):
        print(json.dumps(candidate))
