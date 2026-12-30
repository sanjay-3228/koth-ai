import React, { useEffect, useState } from 'react';

export default function HillCards({ coordinatorUrl, headers, competitionId, teamId }) {
  const [snapshot, setSnapshot] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const url = `${coordinatorUrl}/api/competition/${encodeURIComponent(competitionId)}/hill-operations`;

  useEffect(() => {
    const controller = new AbortController();
    let timer;
    async function refresh() {
      try {
        const response = await fetch(url, { headers: headers(), signal: controller.signal });
        const data = await response.json();
        if (!response.ok) throw new Error(data.message || 'Could not load hills.');
        if (!controller.signal.aborted) setSnapshot(data);
      } catch (failure) {
        if (!controller.signal.aborted) setError(failure.message);
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(refresh, 3000);
      }
    }
    refresh();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [url, headers]);

  async function update(hillId, action, values = {}) {
    setBusy(true);
    setError('');
    try {
      const response = await fetch(url, {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ hill_id: hillId, action, ...values }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.message || 'Could not update hill.');
      setSnapshot(data);
    } catch (failure) {
      setError(failure.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section id="match-hills" aria-label="Match hills" className="content-container">
      <h1 className="view-title">Hills</h1>
      {error && <p role="alert">{error}</p>}
      {!snapshot && !error && <p role="status">Loading hills…</p>}
      {snapshot?.hills.length === 0 && <p>No hills are configured for this match.</p>}
      <div className="grid-2">
        {snapshot?.hills.map((hill) => {
          const operation = snapshot.operations[hill.hill_id] || {};
          const owned = hill.current_owner_team_id === teamId;
          const address = operation.address || (hill.target_host?.includes('://') ? hill.target_host
            : [hill.target_host, hill.target_port].filter(Boolean).join(':'));
          return (
            <article key={hill.hill_id} className="card">
              <h2 className="card-title">{hill.name || `Hill ${hill.hill_id}`}</h2>
              <p>{address || 'No address set'}</p>
              <p>Owner: {hill.current_owner_team_id || hill.current_owner_side || 'Unclaimed'} · Health: {hill.health_status || 'Unknown'}</p>
              <p>Last verified: {hill.last_verified_at ? new Date(hill.last_verified_at * 1000).toLocaleString() : 'No verification recorded'}</p>
              <details>
                <summary>Edit hill URL or LAN address</summary>
                <form onSubmit={(event) => {
                  event.preventDefault();
                  update(hill.hill_id, 'address', { address: new FormData(event.currentTarget).get('address').trim() });
                }}>
                  <label htmlFor={`hill-address-${hill.hill_id}`}>Hill address</label>
                  <input id={`hill-address-${hill.hill_id}`} name="address" type="text"
                    placeholder="https://arena.example.test/hills/1" defaultValue={operation.address || ''} maxLength={2048} />
                  <button type="submit" className="btn btn-secondary" disabled={busy}>Save address</button>
                </form>
              </details>
              <details>
                <summary>Monitoring log ({operation.log?.length || 0})</summary>
                <ul>
                  {operation.log?.map((entry, index) => (
                    <li key={index}>{new Date(entry.at * 1000).toLocaleTimeString()} · {entry.message}</li>
                  ))}
                </ul>
              </details>
              <p role="status">{operation.monitoring ? 'Defense monitoring active' : 'Defense monitoring stopped'}</p>
              {operation.monitoring ? (
                <button type="button" className="btn btn-secondary" disabled={busy}
                  onClick={() => update(hill.hill_id, 'stop')}>Stop Monitoring</button>
              ) : (
                <button type="button" className="btn btn-primary" disabled={busy || !owned}
                  onClick={() => update(hill.hill_id, 'start')}>Start Defense Monitoring</button>
              )}
              {!owned && !operation.monitoring && <p>Your team must own this hill to start monitoring.</p>}
            </article>
          );
        })}
      </div>
    </section>
  );
}
