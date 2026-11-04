export interface UsageSample
{
    timestamp: number;
    cpu: number;
    rss: number;
}

export interface ConnectionInfo
{
    protocol: string;
    type: string;
    local: string;
    remote: string;
    state: string;
}

export interface InstanceInfo
{
    id: string;
    name: string;
    status: 'RUNNING' | 'STOPPED';
    pid: number | null;
    image: string;
    command: string[];
    domains: string[];
    ips: string[];
    logPath: string;
    sandboxId: number | null;
    cpu: number;
    mem: number;
    rss: number;
}

export interface BackupArchiveInfo
{
    filename: string;
    path: string;
    instanceId?: string;
    createdAt?: string;
    sizeBytes: number;
    hasPortableSecrets: boolean;
}

export interface MemoryStats
{
    total: number;
    free: number;
    used: number;
    active: number;
    reclaimable: number;
    percentage: number;
}

export interface AppState
{
    cpuPercentages: number[];
    memoryStats: MemoryStats;
    processes: unknown[];
    instances: InstanceInfo[];
    selectedConnections: ConnectionInfo[];
    instanceLogLines: string[];
    aetherLogLines: string[];
    instanceHistory: UsageSample[];
    instanceNetworkHistory: string[];
}

export function formatBytes( bytes: number ): string
{
    if ( !bytes )
    {
        return '0 B';
    }
    const k = 1024;
    const sizes = [ 'B', 'KB', 'MB', 'GB' ];
    const i = Math.floor( Math.log( bytes ) / Math.log( k ) );
    return parseFloat( ( bytes / Math.pow( k, i ) ).toFixed( 2 ) ) + ' ' + sizes[i];
}

export function formatRss( rssKb: number ): string
{
    return formatBytes( rssKb * 1024 );
}
