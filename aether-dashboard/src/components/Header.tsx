import { type MemoryStats, formatBytes } from '../types';

export interface HeaderProps
{
    hostCpuUsage: number;
    memoryStats: MemoryStats;
    role: string;
    onSignOut: () => void;
}

export function Header( { hostCpuUsage, memoryStats, role, onSignOut }: HeaderProps )
{
    return (
        <header>
            <div className="brand-container">
                <div className="brand-logo">Æ</div>
                <div className="brand-title">Aether Sandbox Monitor</div>
                <span className="badge badge-stopped" style={{ fontSize: '0.7rem', textTransform: 'uppercase' }}>{role}</span>
                <button type="button" onClick={onSignOut}>Sign out</button>
            </div>
            <div className="system-metrics">
                <div className="metric-item">
                    <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                        <span className="metric-label">Host CPU</span>
                        <span className="metric-value">{hostCpuUsage.toFixed( 1 )}%</span>
                    </div>
                    <div className="metric-bar-container">
                        <div
                            className="metric-bar-fill"
                            style={{
                                width: `${hostCpuUsage}%`,
                                backgroundColor: hostCpuUsage > 80 ? 'var(--danger)' : hostCpuUsage > 50 ? 'var(--warning)' : 'var(--success)'
                            }}
                        />
                    </div>
                </div>
                <div className="metric-item" style={{ minWidth: '220px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem' }}>
                        <span className="metric-label">Host Memory</span>
                        <span className="metric-value">
                            {formatBytes( memoryStats.active )} / {formatBytes( memoryStats.total )} ({memoryStats.percentage.toFixed( 1 )}%)
                        </span>
                    </div>
                    <div className="metric-bar-container">
                        <div
                            className="metric-bar-fill-reclaimable"
                            style={{
                                width: `${( ( memoryStats.active + memoryStats.reclaimable ) / ( memoryStats.total || 1 ) ) * 100}%`,
                                position: 'absolute',
                                top: 0,
                                left: 0,
                                height: '100%',
                                backgroundColor: 'rgba(255, 255, 255, 0.25)',
                                borderRadius: '3px',
                                transition: 'width 0.5s ease-out'
                            }}
                        />
                        <div
                            className="metric-bar-fill"
                            style={{
                                width: `${memoryStats.percentage}%`,
                                position: 'absolute',
                                top: 0,
                                left: 0,
                                height: '100%',
                                backgroundColor: memoryStats.percentage > 80 ? 'var(--danger)' : memoryStats.percentage > 50 ? 'var(--warning)' : 'var(--success)',
                                borderRadius: '3px',
                                zIndex: 2
                            }}
                        />
                    </div>
                </div>
            </div>
        </header>
    );
}
