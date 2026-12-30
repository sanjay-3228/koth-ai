import React from 'react';
import TeamInvite from './TeamInvite';
import { Users, ShieldCheck, RefreshCw } from 'lucide-react';

export default function TeamManagementView({
  isLeader,
  teamId,
  teamMgmtData,
  members = [],
  onRefresh,
  coordinatorUrl,
  headers,
}) {
  const roster = teamMgmtData?.members || members;

  return (
    <div className="content-container">
      {/* View Header */}
      <div className="view-header">
        <div>
          <h1 className="view-title">Team Management & Roster</h1>
          <p className="view-subtitle">
            Team roster and hill assignments
          </p>
        </div>

        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          {isLeader && teamMgmtData && roster.length < 4 && (
            <TeamInvite coordinatorUrl={coordinatorUrl} headers={headers} />
          )}
          <button type="button" onClick={onRefresh} className="btn-sm">
            <RefreshCw size={13} />
            <span>Refresh</span>
          </button>
        </div>
      </div>


      {/* Team Profile Card */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <Users size={16} />
            <span>Team Profile: {teamMgmtData?.team_name || teamId}</span>
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            Created: {teamMgmtData?.created_at ? new Date(teamMgmtData.created_at * 1000).toLocaleDateString() : 'Active'}
          </div>
        </div>

        <div className="grid-3" style={{ marginBottom: 14 }}>
          <div style={{ background: 'var(--bg-subtle)', padding: 12, borderRadius: 6, border: '1px solid var(--border-color)' }}>
            <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase' }}>
              Team Identifier
            </div>
            <div style={{ fontSize: 14, fontWeight: 700, marginTop: 2, color: 'var(--text-primary)' }}>
              <code>{teamMgmtData?.team_id || teamId}</code>
            </div>
          </div>

          <div style={{ background: 'var(--bg-subtle)', padding: 12, borderRadius: 6, border: '1px solid var(--border-color)' }}>
            <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase' }}>
              Competition ID
            </div>
            <div style={{ fontSize: 14, fontWeight: 700, marginTop: 2, color: 'var(--text-primary)' }}>
              {teamMgmtData?.competition_id || 'Unassigned'}
            </div>
          </div>

          <div style={{ background: 'var(--bg-subtle)', padding: 12, borderRadius: 6, border: '1px solid var(--border-color)' }}>
            <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase' }}>
              Roster Capacity
            </div>
            <div style={{ fontSize: 14, fontWeight: 700, marginTop: 2, color: 'var(--text-primary)' }}>
              {roster.length} / 4 members
            </div>
          </div>
        </div>

        {teamMgmtData?.description && (
          <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 0 }}>
            {teamMgmtData.description}
          </p>
        )}
      </div>


      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <ShieldCheck size={16} />
            <span>Team roster</span>
          </div>
        </div>

        <div className="table-container">
          <table>
            <thead>
              <tr>
                <th>Role</th>
                <th>Agent Node</th>
                <th>Assigned Hill</th>
                <th>Full Name</th>
                <th>Username</th>
                <th>Account Status</th>
                <th>Last Login</th>
              </tr>
            </thead>
            <tbody>
              {roster.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}>
                    Loading team roster...
                  </td>
                </tr>
              ) : (
                roster.map((m) => (
                  <tr key={m.agent_id}>
                    <td>
                      <span className={`badge ${m.role === 'LEADER' ? 'badge-blue' : 'badge-neutral'}`}>
                        {m.role}
                      </span>
                    </td>
                    <td>
                      <strong>{m.agent_id}</strong>
                    </td>
                    <td>{m.assigned_hill || m.hill_id ? `Hill ${m.assigned_hill || m.hill_id}` : 'Unassigned'}</td>
                    <td>{m.full_name || '--'}</td>
                    <td>
                      <code>{m.username}</code>
                    </td>
                    <td>
                      <span className="badge badge-green">
                        <span className="dot dot-green" /> {m.account_status || 'ACTIVE'}
                      </span>
                    </td>
                    <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {m.last_login && m.last_login > 0
                        ? new Date(m.last_login * 1000).toLocaleString()
                        : 'Never'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

      </div>
    </div>
  );
}

