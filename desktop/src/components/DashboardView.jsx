import React from 'react';
import AgentMonitoringView from './AgentMonitoringView';

export default function DashboardView({ competition, hills = [], ...monitoring }) {
  const matchName = competition?.name || 'Competition workspace';
  return (
    <>
      <div className="content-container" style={{ paddingBottom: 0 }}>
        <div className="view-header">
          <div>
            <h1 className="view-title">Dashboard</h1>
            <p className="view-subtitle">{matchName} · {competition?.mode === 'RED_VS_BLUE' ? 'Red vs Blue' : 'KOTH'}</p>
          </div>
          <span className="badge badge-blue">{competition?.status || 'Ready'}</span>
        </div>
        {competition?.mode !== 'RED_VS_BLUE' && (
          <div className="card" style={{ padding: 16 }}>
            Hills owned: {hills.filter((hill) => hill.ownership_status === 'OWNED').length} / {hills.length}
          </div>
        )}
      </div>
      <AgentMonitoringView {...monitoring} />
    </>
  );
}
