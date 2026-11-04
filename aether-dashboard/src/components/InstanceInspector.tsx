import { useRef, useEffect } from 'preact/hooks';
import { type ConnectionInfo, type InstanceInfo, type UsageSample, formatRss } from '../types';
import { Sparkline } from './Sparkline';
import { BackupBrowser } from './BackupBrowser';

export interface InstanceInspectorProps
{
    selectedInstance: InstanceInfo | undefined;
    activeTab: string;
    role: string;
    instanceHistory: UsageSample[];
    selectedConnections: ConnectionInfo[];
    instanceNetworkHistory: string[];
    instanceLogLines: string[];
    aetherLogLines: string[];
    onSelectTab: ( tab: string ) => void;
}

export function InstanceInspector( {
    selectedInstance,
    activeTab,
    role,
    instanceHistory,
    selectedConnections,
    instanceNetworkHistory,
    instanceLogLines,
    aetherLogLines,
    onSelectTab
}: InstanceInspectorProps )
{
    const logTerminalRef = useRef<HTMLDivElement>( null );

    useEffect( () =>
    {
        if ( ( activeTab === 'logs' || activeTab === 'aether_logs' ) && logTerminalRef.current )
        {
            logTerminalRef.current.scrollTop = logTerminalRef.current.scrollHeight;
        }
    }, [ instanceLogLines, aetherLogLines, activeTab ] );

    return (
        <div className="panel-card" style={{ flex: 1 }}>
            {!selectedInstance ? (
                <div className="empty-inspector">
                    <div className="empty-icon">📊</div>
                    <h2>Aether Sandbox Inspector</h2>
                    <p style={{ marginTop: '0.5rem', maxWidth: '400px', lineHeight: 1.5 }}>
                        Select a sandbox instance from the left panel to begin auditing real-time performance, connection timelines, backups, and application logs.
                    </p>
                </div>
            ) : (
                <div className="inspector-container">
                    <div className="inspector-header">
                        <div>
                            <h2 style={{ fontSize: '1.25rem', fontWeight: 700 }}>{selectedInstance.name}</h2>
                            <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.25rem' }}>Image: {selectedInstance.image}</p>
                        </div>
                        <span className={`badge ${selectedInstance.status === 'RUNNING' ? 'badge-success' : 'badge-stopped'}`}>{selectedInstance.status}</span>
                    </div>

                    {/* Tabs */}
                    <div className="tab-bar">
                        <button className={`tab-btn ${activeTab === 'details' ? 'active' : ''}`} onClick={() => onSelectTab( 'details' )}>Metrics & Charts</button>
                        <button className={`tab-btn ${activeTab === 'sockets' ? 'active' : ''}`} onClick={() => onSelectTab( 'sockets' )}>Network & Sockets</button>
                        <button className={`tab-btn ${activeTab === 'backups' ? 'active' : ''}`} onClick={() => onSelectTab( 'backups' )}>Backups</button>
                        {role !== 'readonly' && (
                            <>
                                <button className={`tab-btn ${activeTab === 'logs' ? 'active' : ''}`} onClick={() => onSelectTab( 'logs' )}>Instance Log</button>
                                <button className={`tab-btn ${activeTab === 'aether_logs' ? 'active' : ''}`} onClick={() => onSelectTab( 'aether_logs' )}>Aether Log</button>
                            </>
                        )}
                    </div>

                    {/* Tab Contents */}
                    <div className="tab-content">
                        {/* Tab 1: Details & Charts */}
                        {activeTab === 'details' && (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                                <div className="details-grid">
                                    <div className="detail-card">
                                        <div className="detail-label">Wrapper PID</div>
                                        <div className="detail-value">{selectedInstance.pid || '-'}</div>
                                    </div>
                                    <div className="detail-card">
                                        <div className="detail-label">Sandbox ID</div>
                                        <div className="detail-value">{selectedInstance.sandboxId !== null ? selectedInstance.sandboxId : '-'}</div>
                                    </div>
                                    <div className="detail-card">
                                        <div className="detail-label">Domains</div>
                                        <div className="detail-value">{selectedInstance.domains.join( ', ' ) || '(none)'}</div>
                                    </div>
                                    <div className="detail-card">
                                        <div className="detail-label">IP Allowed</div>
                                        <div className="detail-value">{selectedInstance.ips.join( ', ' ) || '(none)'}</div>
                                    </div>
                                </div>

                                {/* CPU Sparkline */}
                                <div className="chart-section">
                                    <div className="chart-title">
                                        <span>CPU History</span>
                                        <strong>{selectedInstance.status === 'RUNNING' ? selectedInstance.cpu.toFixed( 1 ) + '%' : '-'}</strong>
                                    </div>
                                    <div className="chart-container">
                                        {instanceHistory.length > 1 ? (
                                            <Sparkline history={instanceHistory} valueKey="cpu" strokeColor="#3b82f6" fillGradId="cpu-grad-fill" />
                                        ) : (
                                            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100%', fontSize: '0.8rem', color: 'var(--text-dim)' }}>
                                                Awaiting history samples...
                                            </div>
                                        )}
                                    </div>
                                </div>

                                {/* RAM Sparkline */}
                                <div className="chart-section">
                                    <div className="chart-title">
                                        <span>RAM History</span>
                                        <strong>{selectedInstance.status === 'RUNNING' ? formatRss( selectedInstance.rss ) : '-'}</strong>
                                    </div>
                                    <div className="chart-container">
                                        {instanceHistory.length > 1 ? (
                                            <Sparkline history={instanceHistory} valueKey="rss" strokeColor="#8b5cf6" fillGradId="ram-grad-fill" />
                                        ) : (
                                            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100%', fontSize: '0.8rem', color: 'var(--text-dim)' }}>
                                                Awaiting history samples...
                                            </div>
                                        )}
                                    </div>
                                </div>
                            </div>
                        )}

                        {/* Tab 2: Sockets and Connection History */}
                        {activeTab === 'sockets' && (
                            <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
                                <h3 style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: '0.75rem', color: 'var(--text-muted)' }}>Active Sockets (lsof)</h3>

                                <div style={{ overflowX: 'auto', marginBottom: '1.5rem' }}>
                                    <table className="sockets-table">
                                        <thead>
                                            <tr>
                                                <th>Protocol</th>
                                                <th>Local Address</th>
                                                <th>Remote Address</th>
                                                <th>State</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {selectedConnections.length === 0 ? (
                                                <tr>
                                                    <td colSpan={4} style={{ textAlign: 'center', color: 'var(--text-dim)', padding: '2rem' }}>No active TCP/UDP connections detected.</td>
                                                </tr>
                                            ) : (
                                                selectedConnections.map( ( c, idx ) => (
                                                    <tr key={idx}>
                                                        <td style={{ fontWeight: 600, color: c.state === 'LISTEN' ? 'var(--text-muted)' : 'var(--success)' }}>{c.protocol.toUpperCase()}</td>
                                                        <td>{c.local}</td>
                                                        <td>{c.remote}</td>
                                                        <td>
                                                            <span className={`badge ${c.state === 'LISTEN' ? 'badge-stopped' : 'badge-success'}`}>{c.state}</span>
                                                        </td>
                                                    </tr>
                                                ) )
                                            )}
                                        </tbody>
                                    </table>
                                </div>

                                <h3 style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: '0.75rem', color: 'var(--text-muted)' }}>Connection Event History</h3>
                                <div className="history-feed">
                                    {instanceNetworkHistory.length === 0 ? (
                                        <div style={{ padding: '1rem', textAlign: 'center', color: 'var(--text-dim)', fontSize: '0.8rem' }}>No socket connection transitions logged yet.</div>
                                    ) : (
                                        instanceNetworkHistory.map( ( line, idx ) =>
                                        {
                                            const isStart = line.includes( 'STARTED' );
                                            const cleanLine = line.replace( /\x1b\[[0-9;]*m/g, '' );
                                            return (
                                                <div key={idx} className="history-item">
                                                    <span className={`bullet ${isStart ? 'bullet-started' : 'bullet-stopped'}`}></span>
                                                    <span>{cleanLine}</span>
                                                </div>
                                            );
                                        } )
                                    )}
                                </div>
                            </div>
                        )}

                        {/* Tab 3: Backups Browser */}
                        {activeTab === 'backups' && (
                            <BackupBrowser
                                selectedInstanceId={selectedInstance.id || selectedInstance.name}
                                role={role}
                            />
                        )}

                        {/* Tab 4: Logs Terminal (Edit role only) */}
                        {role !== 'readonly' && activeTab === 'logs' && (
                            <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
                                    <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Log Tail (last 100 lines)</span>
                                    <button className="btn-secondary" onClick={() =>
                                    {
                                        const text = instanceLogLines.join( '\n' );
                                        navigator.clipboard.writeText( text );
                                    }}>Copy Logs</button>
                                </div>

                                <div className="logs-terminal" ref={logTerminalRef}>
                                    {instanceLogLines.map( ( line, idx ) => (
                                        <div key={idx} className="log-line">{line}</div>
                                    ) )}
                                </div>
                            </div>
                        )}

                        {/* Tab 5: Aether Logs Terminal (Edit role only) */}
                        {role !== 'readonly' && activeTab === 'aether_logs' && (
                            <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
                                    <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Aether Lifecycle Events (last 100 lines)</span>
                                    <button className="btn-secondary" onClick={() =>
                                    {
                                        const text = aetherLogLines.join( '\n' );
                                        navigator.clipboard.writeText( text );
                                    }}>Copy Logs</button>
                                </div>

                                <div className="logs-terminal" ref={logTerminalRef}>
                                    {aetherLogLines.map( ( line, idx ) => (
                                        <div key={idx} className="log-line">{line}</div>
                                    ) )}
                                </div>
                            </div>
                        )}
                    </div>
                </div>
            )}
        </div>
    );
}
