import { type HTMLAttributes } from 'react';

export function Card({ className = '', ...rest }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={`rounded-xl border border-white/5 bg-surface shadow-sm ${className}`}
      {...rest}
    />
  );
}
