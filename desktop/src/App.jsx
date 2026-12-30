import React, { useState, useEffect, useCallback, useRef } from 'react';
import Sidebar from './components/Sidebar';
import CompetitionPanel from './components/CompetitionPanel';
import Header from './components/Header';
import EmergencyStopModal from './components/EmergencyStopModal';
import ActivityView from './components/ActivityView';
import DashboardView from './components/DashboardView';
import TeamManagementView from './components/TeamManagementView';
import HillPortalsView from './components/HillPortalsView';
import HillCards from './components/HillCards';
import CompetitionConfigView from './components/CompetitionConfigView';
import LLMSettingsView from './components/LLMSettingsView';
import SecuritySettingsView from './components/SecuritySettingsView';
import CompetitionWizard from './components/CompetitionWizard';
import RedVsBlueWorkspace from './components/RedVsBlueWorkspace';
import CompetitionLauncher from './components/CompetitionLauncher';
import QuickTeamAccess from './components/QuickTeamAccess';
import MultiAgentCoordinationView from './components/MultiAgentCoordinationView';
import ServerConnectionModal from './components/ServerConnectionModal';

export default function App() {
  const [coordinatorUrl, setCoordinatorUrl] = useState(() => {
    return (window.kothDesktop && window.kothDesktop.backendUrl) || 'http://127.0.0.1:5000';
  });
  const [isServerModalOpen, setIsServerModalOpen] = useState(false);
  const [isFirstLaunch, setIsFirstLaunch] = useState(false);
  const [configLoaded, setConfigLoaded] = useState(false);
  const [restoringSession, setRestoringSession] = useState(Boolean(window.kothDesktop?.getLastSession));
  const [sessionNotice, setSessionNotice] = useState('');
  const lastSessionRef = useRef(null);

  useEffect(() => {
    let isMounted = true;
    const initConfig = async () => {
      try {
        if (window.kothDesktop && window.kothDesktop.getClientConfig) {
          const cfg = await window.kothDesktop.getClientConfig();
          if (cfg && isMounted) {
            const proto = cfg.serverProtocol || 'http';
            const h = cfg.serverHost || '127.0.0.1';
            const p = cfg.serverPort || 5000;
            setCoordinatorUrl(`${proto}://${h}:${p}`);
            if (!cfg.configured) {
              setIsFirstLaunch(true);
            }
          }
        }
      } catch (e) {
        console.error('Failed to init client config:', e);
      } finally {
        if (isMounted) setConfigLoaded(true);
      }
    };
    initConfig();
    return () => { isMounted = false; };
  }, []);

  const handleSaveServerConfig = (newConfig, targetUrl) => {
    setCoordinatorUrl(targetUrl);
    setIsServerModalOpen(false);
    setIsFirstLaunch(false);
    if (token) {
      fetchData();
    }
  };
  const [token, setToken] = useState(() => sessionStorage.getItem('koth_desktop_token') || '');
  const [user, setUser] = useState(() => {
    try {
      return JSON.parse(sessionStorage.getItem('koth_desktop_user') || 'null');
    } catch {
      return null;
    }
  });

  // Auth form state
  const [teamId, setTeamId] = useState(() => user?.team_id || '');
  const [teamName, setTeamName] = useState(() => user?.team_name || '');
  const [showTeamAccess, setShowTeamAccess] = useState(false);

  // Team Management State
  const [teamMgmtData, setTeamMgmtData] = useState(null);

  // Top-Level Application Layer: launcher or workspace
  const [appLayer, setAppLayer] = useState(() => {
    const savedToken = sessionStorage.getItem('koth_desktop_token');
    const savedComp = sessionStorage.getItem('koth_active_comp');
    const savedLayer = sessionStorage.getItem('koth_app_layer');
    if (savedToken && savedComp && savedLayer === 'workspace') {
      return 'workspace';
    }
    return 'launcher';
  });

  const [activeCompetition, setActiveCompetition] = useState(() => {
    try {
      return JSON.parse(sessionStorage.getItem('koth_active_comp') || 'null');
    } catch {
      return null;
    }
  });

  useEffect(() => {
    if (!configLoaded || !window.kothDesktop?.getLastSession) return;
    let cancelled = false;
    async function restore() {
      try {
        const saved = await window.kothDesktop.getLastSession();
        if (!saved || cancelled) return;
        const response = await fetch(`${saved.coordinatorUrl}/api/team/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: saved.username, password: saved.signInKey }),
          signal: AbortSignal.timeout(30000),
        });
        if (response.status === 401) {
          await window.kothDesktop.clearLastSession();
          if (!cancelled) setSessionNotice('Saved sign-in key is no longer valid. Sign in again.');
          return;
        }
        if (!response.ok) throw new Error(`Coordinator returned HTTP ${response.status}`);
        const session = await response.json();
        if (cancelled) return;
        lastSessionRef.current = saved;
        setCoordinatorUrl(saved.coordinatorUrl);
        setToken(session.session_token);
        setUser(session);
        setTeamId(session.team_id);
        setTeamName(session.team_name || '');
        sessionStorage.setItem('koth_desktop_token', session.session_token);
        sessionStorage.setItem('koth_desktop_user', JSON.stringify(session));

        if (saved.competition?.competition_id) {
          const access = await fetch(
            `${saved.coordinatorUrl}/api/competition/${encodeURIComponent(saved.competition.competition_id)}/access`,
            { headers: { 'X-Session-Token': session.session_token } },
          );
          if (cancelled) return;
          if (access.ok) {
            setActiveCompetition(saved.competition);
            sessionStorage.setItem('koth_active_comp', JSON.stringify(saved.competition));
            sessionStorage.setItem('koth_app_layer', 'workspace');
            setAppLayer('workspace');
          } else {
            lastSessionRef.current = { ...saved, competition: null };
            await window.kothDesktop.saveLastSession(lastSessionRef.current);
            setActiveCompetition(null);
            sessionStorage.removeItem('koth_active_comp');
            sessionStorage.setItem('koth_app_layer', 'launcher');
            setAppLayer('launcher');
          }
        } else {
          setActiveCompetition(null);
          sessionStorage.removeItem('koth_active_comp');
          sessionStorage.setItem('koth_app_layer', 'launcher');
          setAppLayer('launcher');
        }
      } catch (error) {
        if (!cancelled) setSessionNotice(`Could not rejoin the last session: ${error.message}. Connect to the team again.`);
      } finally {
        if (!cancelled) setRestoringSession(false);
      }
    }
    restore();
    return () => { cancelled = true; };
  }, [configLoaded]);

  // Dashboard live state
  const [swarmStatus, setSwarmStatus] = useState(null);
  const [hills, setHills] = useState([]);
  const [members, setMembers] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [competitions, setCompetitions] = useState([]);
  const [showWizard, setShowWizard] = useState(false);
  const [activeView, setActiveView] = useState('overview'); // 'overview' | 'team_mgmt' | 'hills' | 'agents' | 'coordinator' | 'tasks' | 'competition' | 'llm' | 'audit' | 'security'
  const [lastSync, setLastSync] = useState(null);
  const [isOffline, setIsOffline] = useState(false);

  // Hill form state
  const [hillConfig, setHillConfig] = useState({
    service_name: '',
    defense_endpoint: '',
  });
  const [flagInput, setFlagInput] = useState('');
  const [actionMsg, setActionMsg] = useState('');
  const [isEmergencyModalOpen, setIsEmergencyModalOpen] = useState(false);

  const headers = useCallback(() => {
    return {
      'Content-Type': 'application/json',
      'X-Session-Token': token,
      'Authorization': `Bearer ${token}`,
    };
  }, [token]);

  // Sync coordinator data
  const fetchData = useCallback(async () => {
    if (!token) return;
    try {
      // 1. Swarm status
      const sRes = await fetch(`${coordinatorUrl}/api/swarm/status`, { headers: headers() });
      if (sRes.status === 401) {
        handleLogout();
        return;
      }
      if (sRes.ok) {
        const sData = await sRes.json();
        setSwarmStatus(sData);
        setIsOffline(false);
      }

      // 2. Hills
      const hRes = await fetch(`${coordinatorUrl}/api/hills`, { headers: headers() });
      if (hRes.ok) {
        const hData = await hRes.json();
        setHills(hData.hills || []);
      }

      // 3. Team members
      const mRes = await fetch(`${coordinatorUrl}/api/team/members?team_id=${teamId}`, { headers: headers() });
      if (mRes.ok) {
        const mData = await mRes.json();
        setMembers(mData.members || []);
      }

      // 4. Audit events
      const aRes = await fetch(`${coordinatorUrl}/api/swarm/audit-log?limit=50`, { headers: headers() });
      if (aRes.ok) {
        const aData = await aRes.json();
        setAuditLogs(aData.events || []);
      }

      // 5. Team Management Details (Leader only)
      if (user?.role === 'LEADER') {
        const tmRes = await fetch(`${coordinatorUrl}/api/team/management?team_id=${teamId}`, { headers: headers() });
        if (tmRes.ok) {
          const tmData = await tmRes.json();
          setTeamMgmtData(tmData);
        }
      }

      // 6. Competitions List
      const compRes = await fetch(`${coordinatorUrl}/api/competitions`, { headers: headers() });
      if (compRes.ok) {
        const compData = await compRes.json();
        setCompetitions(compData.competitions || []);
        if (!activeCompetition && compData.competitions && compData.competitions.length > 0) {
          setActiveCompetition(compData.competitions[0]);
        }
      }

      setLastSync(new Date());
    } catch {
      setIsOffline(true);
    }
  }, [coordinatorUrl, token, teamId, user, headers]);

  const fetchTeamMgmt = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch(`${coordinatorUrl}/api/team/management?team_id=${teamId}`, { headers: headers() });
      if (res.ok) {
        const data = await res.json();
        setTeamMgmtData(data);
      }
    } catch {}
  }, [coordinatorUrl, token, teamId, headers]);

  useEffect(() => {
    if (!token) return;
    let stopped = false;
    let timer;
    async function refresh() {
      await fetchData();
      if (!stopped) timer = setTimeout(refresh, document.hidden ? 8000 : 2000);
    }
    refresh();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [token, fetchData]);

  // Auth Handlers
  const connectQuickTeam = (session, signInKey) => {
    setSessionNotice('');
    if (signInKey && window.kothDesktop?.saveLastSession) {
      const saved = { coordinatorUrl, username: session.username, signInKey, competition: null };
      lastSessionRef.current = saved;
      window.kothDesktop.saveLastSession(saved).catch((error) => {
        setSessionNotice(`Could not save automatic rejoin: ${error.message}`);
      });
    }
    setShowTeamAccess(false);
    setToken(session.session_token);
    setUser(session);
    setTeamId(session.team_id);
    setTeamName(session.team_name || '');
    setMembers([]);
    setActiveCompetition(null);
    sessionStorage.removeItem('koth_active_comp');
    setActiveView('overview');
    sessionStorage.setItem('koth_desktop_token', session.session_token);
    sessionStorage.setItem('koth_desktop_user', JSON.stringify(session));
    sessionStorage.setItem('koth_app_layer', 'launcher');
    setAppLayer('launcher');
  };

  const handleLogout = async () => {
    lastSessionRef.current = null;
    await window.kothDesktop?.clearLastSession?.().catch((error) => {
      setSessionNotice(`Could not clear the saved sign-in: ${error.message}`);
    });
    try {
      await fetch(`${coordinatorUrl}/api/team/logout`, { method: 'POST', headers: headers() });
    } catch {}
    setToken('');
    setUser(null);
    setActiveCompetition(null);
    sessionStorage.removeItem('koth_desktop_token');
    sessionStorage.removeItem('koth_desktop_user');
    sessionStorage.removeItem('koth_active_comp');
    sessionStorage.removeItem('koth_app_layer');
    setAppLayer('launcher');
  };


  // Operations Handlers
  const handleEmergencyStop = async (reason) => {
    try {
      const res = await fetch(`${coordinatorUrl}/api/swarm/kill-switch`, {
        method: 'POST',
        headers: headers(),
        body: JSON.stringify({
          reason: reason || `Operator manual kill triggered by ${user?.username || 'leader'}`,
        }),
      });
      const data = await res.json();
      if (!res.ok) alert(data.message || 'Kill switch failed');
      else fetchData();
    } catch (err) {
      alert(`Error: ${err.message}`);
    }
  };

  const handleResetEmergencyStop = async () => {
    if (!confirm('Confirm reset of persistent emergency stop? Normal swarm operations will resume.')) return;
    try {
      const res = await fetch(`${coordinatorUrl}/api/swarm/kill-switch/reset`, {
        method: 'POST',
        headers: headers(),
        body: JSON.stringify({ agent_id: user?.agent_id || 'operator' }),
      });
      const data = await res.json();
      if (!res.ok) alert(data.message || 'Reset failed');
      else fetchData();
    } catch (err) {
      alert(`Error: ${err.message}`);
    }
  };

  const handleSaveHillConfig = async (hillId) => {
    setActionMsg('');
    try {
      const res = await fetch(`${coordinatorUrl}/api/hill/${hillId}/config`, {
        method: 'POST',
        headers: headers(),
        body: JSON.stringify(hillConfig),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Config failed');
      setActionMsg(`Hill ${hillId} configuration saved.`);
      fetchData();
    } catch (err) {
      setActionMsg(`Error: ${err.message}`);
    }
  };

  const handleSetTeamFlag = async () => {
    if (!flagInput.trim()) return;
    try {
      const response = await fetch(`${coordinatorUrl}/api/team/flag`, {
        method: 'POST',
        headers: headers(),
        body: JSON.stringify({ flag: flagInput }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.message || 'Could not set team flag.');
      setFlagInput('');
      setActionMsg(`Team flag registered for ${data.hill_count} hills.`);
      fetchData();
    } catch (err) {
      setActionMsg(err.message);
    }
  };

  const handleSetHillFlag = async (hillId) => {
    if (!flagInput) return;
    setActionMsg('');
    try {
      const res = await fetch(`${coordinatorUrl}/api/hill/${hillId}/flag`, {
        method: 'POST',
        headers: headers(),
        body: JSON.stringify({ flag: flagInput }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Flag update failed');
      setFlagInput('');
      setActionMsg(`Hill ${hillId} flag hash registered successfully. Plaintext redacted.`);
      fetchData();
    } catch (err) {
      setActionMsg(`Error: ${err.message}`);
    }
  };

  const handleTriggerVerify = async (hillId) => {
    try {
      const res = await fetch(`${coordinatorUrl}/api/hill/${hillId}/verify`, {
        method: 'POST',
        headers: headers(),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Verification failed');
      setActionMsg(`Hill ${hillId} verified: ${data.ownership_status} (${data.health_status})`);
      fetchData();
    } catch (err) {
      setActionMsg(`Error: ${err.message}`);
    }
  };

  const handleLaunchWorkspace = async (comp) => {
    if (!comp) return;

    // Check authentication
    if (!token || !user) {
      return;
    }

    // Authoritative backend verification
    try {
      const res = await fetch(`${coordinatorUrl}/api/competition/${comp.competition_id}/access`, {
        headers: headers(),
      });
      if (!res.ok) {
        const data = await res.json();
        alert(`Access Denied: ${data.error || 'Your team is not authorized for this competition.'}`);
        return;
      }
    } catch (err) {
      console.warn('Backend authorization check network error:', err);
      alert('Unable to verify match access. Check the server connection and try again.');
      return;
    }

    setActiveCompetition(comp);
    if (lastSessionRef.current) {
      lastSessionRef.current = { ...lastSessionRef.current, competition: comp };
      window.kothDesktop.saveLastSession(lastSessionRef.current).catch((error) => {
        setSessionNotice(`Could not save the last match: ${error.message}`);
      });
    }
    sessionStorage.setItem('koth_active_comp', JSON.stringify(comp));
    sessionStorage.setItem('koth_app_layer', 'workspace');
    setAppLayer('workspace');
    fetchData();
  };

  const handleExitToLauncher = () => {
    setShowTeamAccess(false);
    if (lastSessionRef.current) {
      lastSessionRef.current = { ...lastSessionRef.current, competition: null };
      window.kothDesktop.saveLastSession(lastSessionRef.current).catch((error) => {
        setSessionNotice(`Could not save the last session: ${error.message}`);
      });
    }
    sessionStorage.setItem('koth_app_layer', 'launcher');
    setAppLayer('launcher');
  };

  // --------------------------------------------------------------------------
  // LAYER 1 — COMPETITION LAUNCHER (Application Entry Point)
  // --------------------------------------------------------------------------
  if (restoringSession) {
    return <div className="app-loading" role="status">Rejoining your last session…</div>;
  }
  if (appLayer === 'launcher' || !token || !user) {
    return (
      <>
        {sessionNotice && <p role="alert" style={{ padding: 16 }}>{sessionNotice}</p>}
        <CompetitionLauncher
          teamAccess={!user && (
            <details className="card" style={{ padding: 16, marginBottom: 16 }}
              open={showTeamAccess} onToggle={(event) => setShowTeamAccess(event.currentTarget.open)}>
              <summary style={{ cursor: 'pointer', fontWeight: 600 }}>Team setup</summary>
              {showTeamAccess && (
                <QuickTeamAccess
                  coordinatorUrl={coordinatorUrl}
                  onConnect={connectQuickTeam}
                  onBack={() => setShowTeamAccess(false)}
                  onServer={() => setIsServerModalOpen(true)}
                />
              )}
            </details>
          )}
          resumeMatch={token && user ? activeCompetition : null}
          coordinatorUrl={coordinatorUrl}
          headers={headers}
          user={user}
          onLaunchWorkspace={handleLaunchWorkspace}
          onOpenServerModal={() => setIsServerModalOpen(true)}
        />
        <ServerConnectionModal
          isOpen={isServerModalOpen}
          isFirstLaunch={isFirstLaunch}
          onClose={() => setIsServerModalOpen(false)}
          currentUrl={coordinatorUrl}
          onSaveConfig={handleSaveServerConfig}
        />
      </>
    );
  }


  // --------------------------------------------------------------------------
  // LAYER 2 — OPERATIONAL WORKSPACES
  // --------------------------------------------------------------------------

  const isLeader = user.role === 'LEADER';
  const killSwitchActive = swarmStatus?.kill_switch || false;

  return (
    <div className="app-layout">
      {/* Left Sidebar */}
      <Sidebar
        activeView={activeView}
        setActiveView={setActiveView}
        user={user}
        killSwitchActive={killSwitchActive}
      />

      {/* Main Content Area */}
      <div className="main-wrapper">
        {/* Top Header */}
        <Header
          activeView={activeView}
          user={user}
          teamName={teamName}
          competitionId={activeCompetition?.competition_id || teamMgmtData?.competition_id}
          swarmStatus={swarmStatus}
          isOffline={isOffline}
          lastSync={lastSync}
          coordinatorUrl={coordinatorUrl}
          onRefresh={fetchData}
          onTriggerEmergencyStop={() => setIsEmergencyModalOpen(true)}
          onResetEmergencyStop={handleResetEmergencyStop}
          onLogout={handleLogout}
          onExitToLauncher={handleExitToLauncher}
          onOpenServerModal={() => setIsServerModalOpen(true)}
        />

        {/* View Content Scroll Area */}
        <div className="content-scroll">
          <div hidden={activeView !== 'competition_panel'}>
            <CompetitionPanel key={activeCompetition?.competition_id} />
          </div>
          {sessionNotice && <p role="alert" className="card" style={{ padding: 16 }}>{sessionNotice}</p>}
          {activeView === 'overview' && (
            <DashboardView members={members} user={user} swarmStatus={swarmStatus} hills={hills}
              competition={activeCompetition} coordinatorUrl={coordinatorUrl} headers={headers} />
          )}
          {activeView === 'team_mgmt' && (
            <TeamManagementView
              isLeader={isLeader}
              members={members}
              teamId={teamId}
              teamMgmtData={teamMgmtData}
              coordinatorUrl={coordinatorUrl}
              headers={headers}
              onRefresh={isLeader ? fetchTeamMgmt : fetchData}
            />
          )}

          {activeView === 'hills' && activeCompetition?.competition_id && (
            <HillCards key={`${teamId}:${activeCompetition.competition_id}`} coordinatorUrl={coordinatorUrl}
              headers={headers} teamId={teamId} competitionId={activeCompetition.competition_id} />
          )}
          {activeView === 'hills' && (
            <details className="card">
              <summary>Match configuration and tools</summary>
              {
            activeCompetition?.mode === 'RED_VS_BLUE' ? (
              <RedVsBlueWorkspace key={activeCompetition.competition_id} coordinatorUrl={coordinatorUrl}
                headers={headers} user={user} competition={activeCompetition} teamId={teamId}
                swarmStatus={swarmStatus} onRefreshCompetition={fetchData} />
            ) : <HillPortalsView
              key={`${teamId}:${activeCompetition?.competition_id || ''}`}
              user={user}
              hills={hills}
              onSaveConfig={handleSaveHillConfig}
              onSetFlag={handleSetHillFlag}
              onSetTeamFlag={handleSetTeamFlag}
              onVerify={handleTriggerVerify}
              hillConfig={hillConfig}
              setHillConfig={setHillConfig}
              flagInput={flagInput}
              setFlagInput={setFlagInput}
              actionMsg={actionMsg}
            />
              }
            </details>
          )}

          {activeView === 'coordination' && (
            <MultiAgentCoordinationView
              coordinatorUrl={coordinatorUrl}
              headers={headers}
              user={user}
              teamId={teamId}
              competitionId={activeCompetition?.competition_id || teamMgmtData?.competition_id}
              swarmStatus={swarmStatus}
            />
          )}

          {activeView === 'activity' && (
            <ActivityView coordinatorUrl={coordinatorUrl} headers={headers} teamId={teamId}
              competitionId={activeCompetition?.competition_id || teamMgmtData?.competition_id}
              swarmStatus={swarmStatus} auditLogs={auditLogs} onRefresh={fetchData} />
          )}

          {activeView === 'competition' && (
            <CompetitionConfigView
              teamName={teamName}
              teamId={teamId}
              competitionId={activeCompetition?.competition_id || teamMgmtData?.competition_id}
              hills={hills}
              competitions={competitions}
              activeCompetition={activeCompetition}
              onSelectCompetition={(comp) => {
                setActiveCompetition(comp);
                sessionStorage.setItem('koth_active_comp', JSON.stringify(comp));
              }}
              onOpenWizard={handleExitToLauncher}
            />
          )}

          {activeView === 'llm' && (
            <LLMSettingsView
              user={user}
              coordinatorUrl={coordinatorUrl}
              headers={headers}
            />
          )}

          {activeView === 'security' && (
            <SecuritySettingsView
              user={user}
              swarmStatus={swarmStatus}
              onTriggerEmergencyStop={() => setIsEmergencyModalOpen(true)}
              onResetEmergencyStop={handleResetEmergencyStop}
            />
          )}
        </div>
      </div>

      {/* Emergency Stop Confirmation Modal */}
      <EmergencyStopModal
        isOpen={isEmergencyModalOpen}
        onClose={() => setIsEmergencyModalOpen(false)}
        onConfirm={handleEmergencyStop}
        user={user}
      />

      {/* Central Server Connection & Setup Modal */}
      <ServerConnectionModal
        isOpen={isServerModalOpen}
        isFirstLaunch={isFirstLaunch}
        onClose={() => setIsServerModalOpen(false)}
        currentUrl={coordinatorUrl}
        onSaveConfig={handleSaveServerConfig}
      />
    </div>
  );
}
