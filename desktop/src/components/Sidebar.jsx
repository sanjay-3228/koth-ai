import React from 'react';
import {
  LayoutDashboard,
  Users,
  Shield,
  Activity,
  Trophy,
  Bot,
  Lock,
  GitBranch,
} from 'lucide-react';
import { viewTitles } from './navigation';

const main = [
  ['overview', LayoutDashboard], ['competition_panel', Trophy], ['hills', Shield], ['activity', Activity],
  ['coordination', GitBranch],
];

export default function Sidebar({ activeView, setActiveView, user, killSwitchActive }) {
  const isLeader = user?.role === 'LEADER';
  const settings = [
    ...(isLeader ? [['team_mgmt', Users]] : []),
    ['competition', Trophy], ['llm', Bot],
  ];

  function link([id, Icon]) {
    const active = activeView === id;
    return (
      <button key={id} type='button' className={active ? 'sidebar-item active' : 'sidebar-item'}
        aria-current={active ? 'page' : undefined} onClick={() => setActiveView(id)}>
        <Icon size={16} aria-hidden='true' />
        {viewTitles[id]}
        {id === 'security' && killSwitchActive && (
          <span className='sidebar-item-badge badge-red'>HALTED</span>
        )}
      </button>
    );
  }

  function group(label, items) {
    const selected = items.some(([id]) => id === activeView);
    return (
      <details key={label + selected} open={selected}>
        <summary className='sidebar-section-title'>{label}</summary>
        {items.map(link)}
      </details>
    );
  }

  return (
    <aside className='sidebar'>
      <div className='sidebar-header'>
        <div className='sidebar-logo'>
          <div className='sidebar-logo-icon'><Shield size={16} /></div>
          KOTH Command
        </div>
      </div>
      <nav className='sidebar-nav' aria-label='Workspace'>
        <div className='sidebar-section-title'>Competition</div>
        {main.map(link)}
        {link(['security', Lock])}
        {group('Settings', settings)}
      </nav>
      <div className='sidebar-footer'>
        <div className="user-profile-card">
          <div className="user-avatar">
            {(user?.full_name || user?.username || 'U')[0].toUpperCase()}
          </div>
          <div className="user-info">
            <div className="user-name" title={user?.full_name || user?.username}>
              {user?.full_name || user?.username}
            </div>
            <div className="user-role-line">
              <span style={{ fontWeight: 600, color: isLeader ? '#A5C9FF' : '#D1E0F9' }}>
                {user?.role || 'MEMBER'}
              </span>
              {' · '}
              <span>{user?.agent_id || 'Unassigned'}</span>
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
}

