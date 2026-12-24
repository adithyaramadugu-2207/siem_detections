"""Create Sigma input from time-ordered, enriched proxy JSONL, one tenant per stream."""
from collections import deque
import json
import sys


def pairs(events):
    pending = {}
    expiry = deque()
    last = -1
    for row in events:
        now = row['Timestamp']
        if type(now) is not int or now < last:
            raise ValueError('Timestamp must be nondecreasing integer Unix seconds')
        last = now
        while expiry and expiry[0][0] < now - 300:
            _, old_key = expiry.popleft()
            pending[old_key].popleft()
            if not pending[old_key]:
                del pending[old_key]
        if row.get('EventType') != 'ProxyCampaignHit' or row.get('Confidence') != 'high':
            continue
        client, campaign, domain = (row.get(k) for k in ('Client', 'Campaign', 'Domain'))
        if not all(isinstance(v, str) and v.strip() for v in (client, campaign, domain)):
            continue
        domain = domain.lower().rstrip('.')
        if not domain:
            continue
        key = client, campaign
        role, action = row.get('Role'), row.get('Action')
        status = row.get('Status')
        if action == 'ALLOW' and (type(status) is not int or not 200 <= status < 300):
            continue
        if (role, action) in (('tasking', 'BLOCK'), ('bootstrap', 'ALLOW')):
            pending.setdefault(key, deque()).append((now, domain, role, action))
            expiry.append((now, key))
        elif (role, action) == ('tasking', 'ALLOW'):
            emitted = set()
            for stamp, prior, kind, decision in reversed(pending.get(key, ())):
                if stamp == now or prior == domain or kind in emitted:
                    continue
                emitted.add(kind)
                yield dict(EventType='ProxyChannelPair', Timestamp=now, Client=client,
                           Campaign=campaign, FirstTimestamp=stamp, FirstDomain=prior,
                           NextDomain=domain, FirstRole=kind, FirstAction=decision,
                           FirstResult='2xx' if decision == 'ALLOW' else 'blocked',
                           NextRole=role, NextAction=action, NextResult='2xx',
                           Confidence='high', DistinctDomains='true')
                if len(emitted) == 2:
                    break


if __name__ == '__main__':
    for pair in pairs(json.loads(line) for line in sys.stdin if line.strip()):
        print(json.dumps(pair))
