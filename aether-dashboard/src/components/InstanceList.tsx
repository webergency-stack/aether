import { type InstanceInfo, formatRss } from '../types';

export interface InstanceListProps
{
    instances: InstanceInfo[];
    selectedInstanceName: string;
    isOffline: boolean;
    actionLoading: string | null;
    role: string;
    onSelectInstance: ( id: string ) => void;
    onStartInstance: ( id: string ) => void;
    onStopInstance: ( id: string, pid: number ) => void;
    onRestartInstance: ( id: string, pid: number | null ) => void;
}

export function InstanceList( {
    instances,
    selectedInstanceName,
    isOffline,
    actionLoading,
    role,
    onSelectInstance,
    onStartInstance,
    onStopInstance,
    onRestartInstance
}: InstanceListProps )
{
    return (
        <div className="panel-card">
            <div className="panel-header">
                <div className="panel-title">Sandbox Instances ({instances.length})</div>
            </div>

            <div className="pods-list">
                {isOffline && (
                    <div className="offline-banner">
                        <svg width="16" height="16" fill="currentColor" viewBox="0 0 16 16">
                            <path d="M8 15A7 7 0 1 1 8 1a7 7 0 0 1 0 14zm0 1A8 8 0 1 0 8 0a8 8 0 0 0 0 16z" />
                            <path d="M7.002 11a1 1 0 1 1 2 0 1 1 0 0 1-2 0zM7.1 4.995a.905.905 0 1 1 1.8 0l-.35 3.507a.552.552 0 0 1-1.1 0L7.1 4.995z" />
                        </svg>
                        <span>Daemon connection offline. Retrying...</span>
                    </div>
                )}

                {instances.map( instance =>
                {
                    const instId = instance.id || instance.name;
                    const isSelected = instance.name === selectedInstanceName || instance.id === selectedInstanceName;
                    const isRunning = instance.status === 'RUNNING';
                    const isLoading = actionLoading === instId;

                    return (
                        <div key={instId} className={`pod-card ${isSelected ? 'selected' : ''}`} onClick={() => onSelectInstance( instId )}>
                            <div className="pod-card-header">
                                <span className="pod-name">{instance.name || instance.id}</span>
                                <span className={`badge ${isRunning ? 'badge-success' : 'badge-stopped'}`}>{instance.status}</span>
                            </div>
                            <div className="pod-meta-row">
                                <div className="pod-meta-item">CPU: <strong>{isRunning ? instance.cpu.toFixed( 1 ) + '%' : '-'}</strong></div>
                                <div className="pod-meta-item">RAM: <strong>{isRunning ? formatRss( instance.rss ) : '-'}</strong></div>
                            </div>
                            <div className="pod-meta-row" style={{ gridTemplateColumns: '1fr', marginBottom: 0 }}>
                                <div className="pod-meta-item" style={{ fontSize: '0.75rem', textOverflow: 'ellipsis', overflow: 'hidden', whiteSpace: 'nowrap' }}>
                                    Image: <strong>{instance.image}</strong>
                                </div>
                            </div>

                            {role !== 'readonly' ? (
                                <div className="pod-actions" onClick={( e ) => e.stopPropagation()}>
                                    {!isRunning && (
                                        <button className="btn-success" disabled={isLoading} onClick={() => onStartInstance( instId )}>
                                            {isLoading ? 'Starting...' : 'Start'}
                                        </button>
                                    )}
                                    {isRunning && (
                                        <>
                                            <button className="btn-danger" disabled={isLoading} onClick={() => onStopInstance( instId, instance.pid! )}>
                                                {isLoading ? 'Stopping...' : 'Stop'}
                                            </button>
                                            <button className="btn-secondary" disabled={isLoading} onClick={() => onRestartInstance( instId, instance.pid )}>
                                                Restart
                                            </button>
                                        </>
                                    )}
                                </div>
                            ) : null}
                        </div>
                    );
                } )}
            </div>
        </div>
    );
}
