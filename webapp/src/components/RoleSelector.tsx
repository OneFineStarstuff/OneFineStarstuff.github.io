import { useRef } from 'react';
import type { KeyboardEvent } from 'react';
import { Role } from '../types/gien';

interface Props { role: Role; onChange: (r: Role) => void; }

const ROLES: { id: Role; label: string }[] = [
  { id: 'supervisor', label: 'Supervisor / Regulator' },
  { id: 'engineer', label: 'Governance Engineer' },
  { id: 'educational', label: 'Educational' }
];

export default function RoleSelector({ role, onChange }: Props) {
  const groupRef = useRef<HTMLDivElement>(null);

  const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const forward = e.key === 'ArrowRight' || e.key === 'ArrowDown';
    const backward = e.key === 'ArrowLeft' || e.key === 'ArrowUp';
    if (!forward && !backward) return;
    e.preventDefault();
    const nextIndex = (index + (forward ? 1 : -1) + ROLES.length) % ROLES.length;
    onChange(ROLES[nextIndex].id);
    groupRef.current?.querySelectorAll<HTMLButtonElement>('[role="radio"]')[nextIndex]?.focus();
  };

  return (
    <div ref={groupRef} role="radiogroup" aria-label="Audience role" className="flex gap-2">
      {ROLES.map((r, i) => (
        <button
          key={r.id}
          type="button"
          role="radio"
          aria-checked={role === r.id}
          tabIndex={role === r.id ? 0 : -1}
          onClick={() => onChange(r.id)}
          onKeyDown={(e) => onKeyDown(e, i)}
          className={
            'px-3 py-1.5 text-sm rounded-md border transition ' +
            (role === r.id
              ? 'bg-slate-900 text-white border-slate-900 dark:bg-white dark:text-slate-900'
              : 'border-slate-300 dark:border-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800')
          }
        >
          {r.label}
        </button>
      ))}
    </div>
  );
}
