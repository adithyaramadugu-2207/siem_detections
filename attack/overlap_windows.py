"""Flattened UDM JSONL, one tenant per run, sorted by Unix seconds."""
from collections import Counter, deque
import json
import sys


def buckets(e):
    ip = e.get('principal.ip')
    kind = e.get('metadata.event_type')
    if not ip:
        return
    if kind == 'NETWORK_CONNECTION' and e.get('network.direction') == 'OUTBOUND':
        peer, sent, received = (e.get(k) for k in ('target.ip', 'network.sent_bytes', 'network.received_bytes'))
        if peer and isinstance(sent, int) and sent > 0:
            yield 'outbound', (ip, peer), 3600, (sent, 0)
            if isinstance(received, int) and received >= 0:
                yield 'bidirectional', (ip, peer), 3600, (sent, received)
    if e.get('security_result.action') != 'ALLOW':
        return
    actor, token, device, uid = (e.get(k) for k in (
        'principal.user.userid', 'network.session_id', 'principal.asset_id', 'metadata.id'))
    if not all((actor, token, device, uid)):
        return
    app = e.get('target.application')
    if app and all(e.get('ref.' + key) is True for key in (
            'api_authorization_sources', 'accepted_delegated_token_events', 'protected_api_audiences')):
        yield 'delegated_api', (actor, app, token), 300, (uid, device, ip)
    provider, host = e.get('metadata.product_name'), e.get('target.hostname')
    if kind == 'NETWORK_HTTP' and provider and host and e.get('ref.cookie_session_sources') is True:
        yield 'cookie_http', (provider, actor, host, token), 300, (uid, device, ip)


def metrics(events):
    """Maintain (now - duration, now] independently for each stream and key."""
    groups = {}
    expiry = {300: deque(), 3600: deque()}
    last = -1

    def adjust(key, values, delta):
        state = groups[key]
        state['size'] += delta
        if len(values) == 2:
            state['sent'] += delta * values[0]
            state['received'] += delta * values[1]
        else:
            for field, value in zip(('requests', 'devices', 'addresses'), values):
                counts = state.setdefault(field, Counter())
                counts[value] += delta
                if counts[value] == 0:
                    del counts[value]

    for e in events:
        now = e['event_time']
        if type(now) is not int or now < last:
            raise ValueError('Expected sorted Unix seconds')
        last = now
        for duration, queue in expiry.items():
            while queue and queue[0][0] <= now - duration:
                _, key, values = queue.popleft()
                adjust(key, values, -1)
                if not groups[key]['size']:
                    del groups[key]
        for stream, group, duration, values in buckets(e):
            key = (stream, group)
            state = groups.setdefault(key, dict(size=0, sent=0, received=0))
            adjust(key, values, 1)
            expiry[duration].append((now, key, values))
            result = dict(event_time=now, stream=stream, group=list(group))
            if duration == 300:
                result.update({k: len(state[k]) for k in ('requests', 'devices', 'addresses')})
            else:
                result.update(sent=state['sent'], received=state['received'],
                              average_sent=state['sent'] / state['size'])
            yield result


if __name__ == '__main__':
    for record in metrics(json.loads(line) for line in sys.stdin if line.strip()):
        print(json.dumps(record))
