import type { UsageSample } from '../types';

export interface SparklineProps
{
    history: UsageSample[];
    valueKey: 'cpu' | 'rss';
    strokeColor: string;
    fillGradId: string;
}

export function Sparkline( { history, valueKey, strokeColor, fillGradId }: SparklineProps )
{
    if ( !history || history.length < 2 )
    {
        return null;
    }

    const vals = history.map( h => h[valueKey] );
    const maxVal = Math.max( ...vals, 1 );

    const width = 500;
    const height = 80;
    const pad = 5;

    const points = history.map( ( h, idx ) =>
    {
        const x = ( idx / ( history.length - 1 ) ) * width;
        const y = height - ( ( h[valueKey] / maxVal ) * ( height - pad * 2 ) + pad );
        return { x, y };
    } );

    const linePointsStr = points.map( p => `${p.x},${p.y}` ).join( ' ' );
    const areaPathStr = `M 0,${height} ` + points.map( p => `L ${p.x},${p.y}` ).join( ' ' ) + ` L ${width},${height} Z`;

    return (
        <svg viewBox={`0 0 ${width} ${height}`} className="sparkline-svg" preserveAspectRatio="none">
            <defs>
                <linearGradient id={fillGradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={strokeColor} stopOpacity={0.25} />
                    <stop offset="100%" stopColor={strokeColor} stopOpacity={0.0} />
                </linearGradient>
            </defs>
            <path d={areaPathStr} fill={`url(#${fillGradId})`} />
            <polyline points={linePointsStr} fill="none" stroke={strokeColor} strokeWidth={2.5} strokeLinecap="round" strokeLinejoin="round" />
        </svg>
    );
}
