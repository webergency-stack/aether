import { useState, useEffect } from 'preact/hooks';
import type { AppState } from './types';
import { Header } from './components/Header';
import { InstanceList } from './components/InstanceList';
import { InstanceInspector } from './components/InstanceInspector';

export function App()
{
    const [ state, setState ] = useState<AppState>( {
        cpuPercentages: [],
        memoryStats: { total: 0, free: 0, used: 0, active: 0, reclaimable: 0, percentage: 0 },
        processes: [],
        instances: [],
        selectedConnections: [],
        instanceLogLines: [],
        aetherLogLines: [],
        instanceHistory: [],
        instanceNetworkHistory: []
    } );
    const [ selectedInstanceName, setSelectedInstanceName ] = useState<string>( '' );
    const [ activeTab, setActiveTab ] = useState<string>( 'details' );
    const [ isOffline, setIsOffline ] = useState<boolean>( false );
    const [ actionLoading, setActionLoading ] = useState<string | null>( null );
    const [ role, setRole ] = useState<string | null>( null );
    const [ signInName, setSignInName ] = useState( '' );
    const [ signInPassword, setSignInPassword ] = useState( '' );
    const [ signInError, setSignInError ] = useState( '' );

    useEffect( () =>
    {
        if ( role === 'readonly' && ( activeTab === 'logs' || activeTab === 'aether_logs' ) )
        {
            setActiveTab( 'details' );
        }
    }, [ role, activeTab ] );

    // Poll state every 1 second once a session exists
    useEffect( () =>
    {
        if ( !role )
        {
            return;
        }
        let isMounted = true;
        const fetchData = async () =>
        {
            try
            {
                const logLinesCount = ( role !== 'readonly' && ( activeTab === 'logs' || activeTab === 'aether_logs' ) ) ? 100 : 0;
                const res = await fetch( `/api/state?viewMode=instances&selectedInstance=${encodeURIComponent( selectedInstanceName )}&logLinesCount=${logLinesCount}`, { credentials: 'include' } );
                if ( res.status === 401 )
                {
                    if ( isMounted )
                    {
                        setRole( null );
                    }
                    return;
                }
                if ( !res.ok )
                {
                    throw new Error( 'API request failed' );
                }
                const data = await res.json();

                if ( isMounted )
                {
                    setState( data );
                    setIsOffline( false );
                }
            }
            catch ( _err )
            {
                if ( isMounted )
                {
                    setIsOffline( true );
                }
            }
        };

        fetchData();
        const interval = setInterval( fetchData, 1000 );

        return () =>
        {
            isMounted = false;
            clearInterval( interval );
        };
    }, [ selectedInstanceName, activeTab, role ] );

    const startInstance = async ( id: string ) =>
    {
        if ( role === 'readonly' )
        {
            return;
        }
        setActionLoading( id );
        try
        {
            const res = await fetch( '/api/start', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify( { id } )
            } );
            const result = await res.json();
            if ( !result.success )
            {
                alert( result.error || 'Failed to start instance' );
            }
        }
        catch ( _e )
        {
            alert( 'Network error starting instance' );
        }
        setActionLoading( null );
    };

    const stopInstance = async ( id: string, pid: number ) =>
    {
        if ( role === 'readonly' )
        {
            return;
        }
        setActionLoading( id );
        try
        {
            const res = await fetch( '/api/stop', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify( { id, pid } )
            } );
            const result = await res.json();
            if ( !result.success )
            {
                alert( result.error || 'Failed to stop instance' );
            }
        }
        catch ( _e )
        {
            alert( 'Network error stopping instance' );
        }
        setActionLoading( null );
    };

    const restartInstance = async ( id: string, pid: number | null ) =>
    {
        if ( role === 'readonly' )
        {
            return;
        }
        setActionLoading( id );
        try
        {
            if ( pid )
            {
                await fetch( '/api/stop', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify( { id, pid } )
                } );
            }
            await fetch( '/api/start', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify( { id } )
            } );
        }
        catch ( _e )
        {
            alert( 'Error restarting instance' );
        }
        setActionLoading( null );
    };

    const hostCpuUsage = state.cpuPercentages.length > 0
        ? state.cpuPercentages.reduce( ( a, b ) => a + b, 0 ) / state.cpuPercentages.length
        : 0;

    const selectedInstance = state.instances.find( p => p.id === selectedInstanceName || p.name === selectedInstanceName );

    const submitSignIn = async ( event: Event ) =>
    {
        event.preventDefault();
        setSignInError( '' );
        const res = await fetch( '/api/session/sign-in', {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify( { name: signInName, password: signInPassword } ),
        } );
        if ( !res.ok )
        {
            setSignInError( 'invalid credentials' );
            return;
        }
        const data = await res.json();
        setRole( data.role || 'readonly' );
    };

    const signOut = async () =>
    {
        await fetch( '/api/session/sign-out', { method: 'POST', credentials: 'include' } );
        setRole( null );
    };

    if ( !role )
    {
        return (
            <form onSubmit={submitSignIn}>
                <h1>Sign in</h1>
                <label>Name <input value={signInName} onInput={( e ) => setSignInName( ( e.target as HTMLInputElement ).value )} /></label>
                <label>Password <input type="password" value={signInPassword} onInput={( e ) => setSignInPassword( ( e.target as HTMLInputElement ).value )} /></label>
                <button type="submit">Sign in</button>
                {signInError ? <p>{signInError}</p> : null}
            </form>
        );
    }

    return (
        <>
            <Header
                hostCpuUsage={hostCpuUsage}
                memoryStats={state.memoryStats}
                role={role}
                onSignOut={signOut}
            />

            <main>
                <InstanceList
                    instances={state.instances}
                    selectedInstanceName={selectedInstanceName}
                    isOffline={isOffline}
                    actionLoading={actionLoading}
                    role={role}
                    onSelectInstance={setSelectedInstanceName}
                    onStartInstance={startInstance}
                    onStopInstance={stopInstance}
                    onRestartInstance={restartInstance}
                />

                <InstanceInspector
                    selectedInstance={selectedInstance}
                    activeTab={activeTab}
                    role={role}
                    instanceHistory={state.instanceHistory}
                    selectedConnections={state.selectedConnections}
                    instanceNetworkHistory={state.instanceNetworkHistory}
                    instanceLogLines={state.instanceLogLines}
                    aetherLogLines={state.aetherLogLines}
                    onSelectTab={setActiveTab}
                />
            </main>
        </>
    );
}
