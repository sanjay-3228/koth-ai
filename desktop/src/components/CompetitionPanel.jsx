import React, { useReducer, useState } from 'react';

const agents = ['Agent 1', 'Agent 2', 'Agent 3', 'Agent 4'];
const hills = ['Hill 1', 'Hill 2', 'Hill 3', 'Hill 4'];
const initialState = { assignments: [], events: [] };

export function simulationReducer(state, action) {
  if (action.type === 'attack') {
    const { agent, hill } = action;
    if (!agents.includes(agent) || !hills.includes(hill) ||
        state.assignments.some((assignment) => assignment.agent === agent || assignment.hill === hill)) {
      return state;
    }
    return {
      assignments: [...state.assignments, { agent, hill, status: 'Attacking' }],
      events: [`${agent} started attacking ${hill}.`, ...state.events],
    };
  }

  if (action.type === 'capture' || action.type === 'fail') {
    const { hill, agent } = action;
    const attempt = state.assignments.find(
      (assignment) => assignment.hill === hill && assignment.agent === agent && assignment.status === 'Attacking',
    );
    if (!attempt) return state;
    const captured = action.type === 'capture';
    return {
      assignments: captured
        ? state.assignments.map((assignment) => (
          assignment === attempt ? { ...attempt, status: 'Defending' } : assignment
        ))
        : state.assignments.filter((assignment) => assignment !== attempt),
      events: [
        captured
          ? `${agent} captured ${hill} and is now defending it.`
          : `${agent} failed to capture ${hill} and is available for reassignment.`,
        ...state.events,
      ],
    };
  }

  return state;
}

export default function CompetitionPanel() {
  const [{ assignments, events }, dispatch] = useReducer(simulationReducer, initialState);
  const [agent, setAgent] = useState('');
  const [hill, setHill] = useState('');
  const availableAgents = agents.filter((name) => !assignments.some((item) => item.agent === name));
  const availableHills = hills.filter((name) => !assignments.some((item) => item.hill === name));

  function attack(event) {
    event.preventDefault();
    dispatch({ type: 'attack', agent, hill });
    setAgent('');
    setHill('');
  }

  return (
    <section aria-label="Competition simulation" style={{ display: 'grid', gap: 16 }}>
      <p>Simulation. Choose an outcome for each attack when you’re ready.</p>
      <form className="card" onSubmit={attack} style={{ padding: 16, display: 'grid', gap: 12 }}>
        <label htmlFor="simulation-agent">Agent</label>
        <select id="simulation-agent" className="form-input" value={agent}
          onChange={(event) => setAgent(event.target.value)} disabled={!availableAgents.length}>
          <option value="">{availableAgents.length ? 'Select an available agent' : 'All agents assigned'}</option>
          {availableAgents.map((name) => <option key={name}>{name}</option>)}
        </select>
        <label htmlFor="simulation-hill">Hill</label>
        <select id="simulation-hill" className="form-input" value={hill}
          onChange={(event) => setHill(event.target.value)} disabled={!availableHills.length}>
          <option value="">{availableHills.length ? 'Select an open hill' : 'All hills assigned'}</option>
          {availableHills.map((name) => <option key={name}>{name}</option>)}
        </select>
        <div>
          <button className="btn btn-primary" type="submit"
            disabled={!availableAgents.includes(agent) || !availableHills.includes(hill)}>Attack</button>
        </div>
      </form>
      <div className="card" style={{ padding: 16 }}>
        <h2>Hills</h2>
        <ul>
          {hills.map((name) => {
            const assignment = assignments.find((item) => item.hill === name);
            return (
              <li key={name}>
                <strong>{name}</strong> · {assignment
                  ? `${assignment.agent} · ${assignment.status === 'Defending' ? 'Captured · Defending' : 'Attacking'}`
                  : 'Open'}
                {assignment?.status === 'Attacking' && (
                  <div style={{ display: 'flex', gap: 8, marginBlock: 8 }}>
                    <button type="button" className="btn btn-primary" aria-label={`Confirm capture of ${name}`}
                      onClick={() => dispatch({ type: 'capture', hill: name, agent: assignment.agent })}>
                      Confirm capture
                    </button>
                    <button type="button" className="btn btn-secondary" aria-label={`Mark attack on ${name} as failed`}
                      onClick={() => dispatch({ type: 'fail', hill: name, agent: assignment.agent })}>
                      Mark failed
                    </button>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      </div>
      <div className="card" style={{ padding: 16 }}>
        <h2>Simulation log</h2>
        <ul aria-live="polite">
          {events.length ? events.map((event, index) => (
            <li key={events.length - index}>{event}</li>
          )) : <li>No assignments yet.</li>}
        </ul>
      </div>
    </section>
  );
}
