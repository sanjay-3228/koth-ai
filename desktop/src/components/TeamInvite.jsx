import React, { useState } from 'react';

export default function TeamInvite({ coordinatorUrl, headers }) {
  const [invite, setInvite] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function createInvite() {
    setBusy(true);
    setError('');
    setInvite(null);
    try {
      const response = await fetch(`${coordinatorUrl}/api/team/invites`, { method: 'POST', headers: headers() });
      const data = await response.json();
      if (!response.ok) throw new Error(data.message || 'Unable to create invite.');
      setInvite(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <button type="button" className="btn btn-secondary" onClick={createInvite} disabled={busy}>
        {busy ? 'Creating…' : 'Invite teammate'}
      </button>
      {error && <p role="alert">{error}</p>}
      {invite && (
        <div style={{ marginTop: 8 }}>
          <label htmlFor="team-invite">Single-use invite · expires at {new Date(invite.expires_at * 1000).toLocaleTimeString()}</label>
          <input id="team-invite" className="form-input" value={invite.invite_code} readOnly
            onFocus={(event) => event.target.select()} />
          <small>Share this code and the coordinator’s LAN address privately.</small>
        </div>
      )}
    </div>
  );
}
