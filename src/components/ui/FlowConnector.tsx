interface FlowConnectorProps {
  orientation?: 'horizontal' | 'vertical';
  state?: 'idle' | 'active' | 'blocked';
  /** Hide on small screens / show on large (used by the responsive grids). */
  className?: string;
}

const STATE_COLOR: Record<NonNullable<FlowConnectorProps['state']>, string> = {
  idle: '#D6CFC4',
  active: '#1D4ED8',
  blocked: '#E07A86',
};

/**
 * Decorative animated packet rail between two architecture nodes.
 * The packet keeps flowing (dashed stroke + animateMotion) but is purely visual.
 */
export function FlowConnector({
  orientation = 'horizontal',
  state = 'idle',
  className = '',
}: FlowConnectorProps) {
  const color = STATE_COLOR[state];
  const isHorizontal = orientation === 'horizontal';
  const width = isHorizontal ? 40 : 12;
  const height = isHorizontal ? 12 : 32;
  const path = isHorizontal ? 'M 0 6 L 40 6' : 'M 6 0 L 6 32';
  const lineProps = isHorizontal
    ? { x1: 0, y1: 6, x2: 40, y2: 6 }
    : { x1: 6, y1: 0, x2: 6, y2: 32 };

  return (
    <svg
      aria-hidden="true"
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      className={`shrink-0 ${className}`}
      preserveAspectRatio="none"
    >
      <line {...lineProps} stroke="#E5E0D8" strokeWidth={1.75} />
      <line
        {...lineProps}
        stroke={color}
        strokeWidth={1.75}
        className={state === 'active' ? 'svg-flow-active' : ''}
        strokeDasharray={state === 'blocked' ? '4 4' : undefined}
        opacity={state === 'idle' ? 0 : 1}
      />
      {state !== 'idle' && (
        <circle r="2.5" fill={color}>
          <animateMotion dur="1.6s" repeatCount="indefinite" path={path} />
        </circle>
      )}
    </svg>
  );
}
