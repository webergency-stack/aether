import { useState, useEffect } from 'preact/hooks';
import { type BackupArchiveInfo, formatBytes } from '../types';

export interface BackupBrowserProps
{
    selectedInstanceId: string;
    role: string;
}

export function BackupBrowser( { selectedInstanceId, role }: BackupBrowserProps )
{
    const [ backups, setBackups ] = useState<BackupArchiveInfo[]>( [] );
    const [ loading, setLoading ] = useState<boolean>( false );
    const [ actionBusy, setActionBusy ] = useState<boolean>( false );
    const [ createPassphrase, setCreatePassphrase ] = useState<string>( '' );
    const [ restorePassphrase, setRestorePassphrase ] = useState<string>( '' );
    const [ statusMessage, setStatusMessage ] = useState<string>( '' );
    const [ errorMessage, setErrorMessage ] = useState<string>( '' );

    const fetchBackups = async () =>
    {
        setLoading( true );
        try
        {
            const res = await fetch( '/api/backups', { credentials: 'include' } );
            if ( res.ok )
            {
                const data = await res.json();
                if ( data.success && Array.isArray( data.backups ) )
                {
                    setBackups( data.backups );
                }
            }
        }
        catch ( _err )
        {
            // Keep existing list on transient error
        }
        setLoading( false );
    };

    useEffect( () =>
    {
        fetchBackups();
    }, [ selectedInstanceId ] );

    const handleCreateBackup = async () =>
    {
        if ( role === 'readonly' )
        {
            return;
        }
        setActionBusy( true );
        setStatusMessage( '' );
        setErrorMessage( '' );
        try
        {
            const payload: Record<string, string> = { id: selectedInstanceId };
            if ( createPassphrase.trim() )
            {
                payload.passphrase = createPassphrase.trim();
            }
            const res = await fetch( '/api/instance/backup', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify( payload )
            } );
            const data = await res.json();
            if ( data.success )
            {
                setStatusMessage( `Backup created: ${data.path || 'success'}` );
                setCreatePassphrase( '' );
                await fetchBackups();
            }
            else
            {
                setErrorMessage( data.error || 'Failed to create backup' );
            }
        }
        catch ( _err )
        {
            setErrorMessage( 'Network error creating backup' );
        }
        setActionBusy( false );
    };

    const handleRestoreBackup = async ( backupPath: string ) =>
    {
        if ( role === 'readonly' )
        {
            return;
        }
        setActionBusy( true );
        setStatusMessage( '' );
        setErrorMessage( '' );
        try
        {
            const payload: Record<string, string> = { backupPath };
            if ( restorePassphrase.trim() )
            {
                payload.passphrase = restorePassphrase.trim();
            }
            const res = await fetch( '/api/instance/restore', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify( payload )
            } );
            const data = await res.json();
            if ( data.success )
            {
                setStatusMessage( `Restored instance '${data.instanceId || selectedInstanceId}' from ${backupPath}` );
                setRestorePassphrase( '' );
            }
            else
            {
                setErrorMessage( data.error || 'Failed to restore backup' );
            }
        }
        catch ( _err )
        {
            setErrorMessage( 'Network error restoring backup' );
        }
        setActionBusy( false );
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', height: '100%' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                <h3 style={{ fontSize: '0.9rem', fontWeight: 600, color: 'var(--text-muted)', margin: 0 }}>
                    Managed Backups ({backups.length})
                </h3>
                <button className="btn-secondary" disabled={loading || actionBusy} onClick={fetchBackups}>
                    {loading ? 'Refreshing...' : 'Refresh'}
                </button>
            </div>

            {role !== 'readonly' && (
                <div className="detail-card" style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
                    <input
                        type="password"
                        placeholder="Optional portable secrets passphrase"
                        value={createPassphrase}
                        onInput={( e ) => setCreatePassphrase( ( e.target as HTMLInputElement ).value )}
                        style={{ flex: 1, minWidth: '200px', padding: '0.4rem 0.6rem', borderRadius: '6px', border: '1px solid var(--border)', background: 'var(--bg-dark)', color: 'var(--text-main)' }}
                    />
                    <button className="btn-success" disabled={actionBusy} onClick={handleCreateBackup}>
                        {actionBusy ? 'Working...' : `Backup ${selectedInstanceId}`}
                    </button>
                    <input
                        type="password"
                        placeholder="Passphrase for encrypted restore"
                        value={restorePassphrase}
                        onInput={( e ) => setRestorePassphrase( ( e.target as HTMLInputElement ).value )}
                        style={{ flex: 1, minWidth: '200px', padding: '0.4rem 0.6rem', borderRadius: '6px', border: '1px solid var(--border)', background: 'var(--bg-dark)', color: 'var(--text-main)' }}
                    />
                </div>
            )}

            {statusMessage && (
                <div style={{ padding: '0.6rem 0.85rem', borderRadius: '6px', background: 'rgba(16, 185, 129, 0.15)', color: 'var(--success)', fontSize: '0.8rem' }}>
                    {statusMessage}
                </div>
            )}
            {errorMessage && (
                <div style={{ padding: '0.6rem 0.85rem', borderRadius: '6px', background: 'rgba(239, 68, 68, 0.15)', color: 'var(--danger)', fontSize: '0.8rem' }}>
                    {errorMessage}
                </div>
            )}

            <div style={{ overflowX: 'auto' }}>
                <table className="sockets-table">
                    <thead>
                        <tr>
                            <th>Archive</th>
                            <th>Instance</th>
                            <th>Created</th>
                            <th>Size</th>
                            <th>Secrets</th>
                            {role !== 'readonly' && <th>Action</th>}
                        </tr>
                    </thead>
                    <tbody>
                        {backups.length === 0 ? (
                            <tr>
                                <td colSpan={role !== 'readonly' ? 6 : 5} style={{ textAlign: 'center', color: 'var(--text-dim)', padding: '2rem' }}>
                                    No managed backup archives found in /var/lib/aether/backups/.
                                </td>
                            </tr>
                        ) : (
                            backups.map( ( b ) => (
                                <tr key={b.path}>
                                    <td style={{ fontWeight: 600 }}>{b.filename}</td>
                                    <td>{b.instanceId || '-'}</td>
                                    <td>{b.createdAt || '-'}</td>
                                    <td>{formatBytes( b.sizeBytes )}</td>
                                    <td>
                                        <span className={`badge ${b.hasPortableSecrets ? 'badge-success' : 'badge-stopped'}`}>
                                            {b.hasPortableSecrets ? 'Encrypted' : 'Omitted'}
                                        </span>
                                    </td>
                                    {role !== 'readonly' && (
                                        <td>
                                            <button
                                                className="btn-secondary"
                                                disabled={actionBusy}
                                                onClick={() => handleRestoreBackup( b.path )}
                                            >
                                                Restore
                                            </button>
                                        </td>
                                    )}
                                </tr>
                            ) )
                        )}
                    </tbody>
                </table>
            </div>
        </div>
    );
}
