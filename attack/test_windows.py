"""Replay normalized Sigma role matches for every generated window plan."""
from correlation_windows import PLANS, reduce_hits


def record(key, role, t):
    cfg = PLANS[key]
    e = {field: 'group' for field in cfg['keys'][role] + cfg.get('partition', {}).get(role, [])}
    for r, _, field, _ in cfg['metrics'].values():
        if r == role:
            e[field] = 10
    for left, lf, _, right, rf in cfg.get('compare', []):
        if role == left:
            e[lf] = 'left'
        if role == right:
            e[rf] = 'right'
    e['metadata.event_timestamp.seconds'] = t
    e['metadata.id'] = str(t)
    return {'input': key+'_'+role, 'event': e}


for key, cfg in PLANS.items():
    assert all(cfg['keys'].values()), key
    roles = list(cfg['keys'])
    for left, _, op, right, _ in cfg.get('compare', []):
        if op == '>' and roles.index(left) < roles.index(right):
            roles.remove(left)
            roles.append(left)
    hits = [record(key, r, 100+i) for i, r in enumerate(roles)]
    if cfg.get('absent'):
        assert not list(reduce_hits(hits[:1]))
        assert list(reduce_hits(hits[:1], 1050))
        assert not list(reduce_hits([record(key, 'idp', 90), hits[0]], 1050))
        continue
    result = list(reduce_hits(hits))
    assert result and result[-1]['complete'], key
    assert set(cfg['thresholds']) <= result[-1].keys(), key
    if len(roles) > 1:
        assert not list(reduce_hits(hits[:-1])), key
        hits[-1]['event'][cfg['keys'][roles[-1]][0]] = 'other'
        assert not list(reduce_hits(hits)), key

print(len(PLANS), 'compound window plans replayed')
