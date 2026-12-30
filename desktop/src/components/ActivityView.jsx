import React, { useState } from 'react';
import TaskManagementView from './TaskManagementView';
import NotificationFeed from './NotificationFeed';
import AuditLogsView from './AuditLogsView';

const sections = ['Events', 'Tasks', 'Audit'];

export default function ActivityView({ coordinatorUrl, headers, teamId, competitionId, swarmStatus, auditLogs, onRefresh }) {
  const [section, setSection] = useState('Events');
  return (
    <>
      <div className="content-container" style={{ paddingBottom: 0 }}>
        <nav aria-label="Activity sections" style={{ display: 'flex', gap: 8 }}>
          {sections.map((name) => (
            <button key={name} type="button" aria-pressed={section === name}
              className={`btn ${section === name ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => setSection(name)}>{name}</button>
          ))}
        </nav>
      </div>
      {section === 'Events' && <NotificationFeed {...{ coordinatorUrl, headers, teamId, competitionId }} />}
      {section === 'Tasks' && <TaskManagementView swarmStatus={swarmStatus} />}
      {section === 'Audit' && <AuditLogsView auditLogs={auditLogs} onRefresh={onRefresh} />}
    </>
  );
}
