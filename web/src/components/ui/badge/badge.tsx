import { HTMLAttributes } from 'react';
import { cn } from '@/lib/utils/cn';

type BadgeVariant = 'critical' | 'high' | 'medium' | 'low' | 'outline' | 'default';

interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
}

export function Badge({ className, variant = 'default', ...props }: BadgeProps) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium capitalize',
        {
          'bg-danger-500/10 text-danger-600 dark:text-danger-500': variant === 'critical',
          'bg-warning-500/15 text-warning-600 dark:text-warning-500': variant === 'high',
          'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400':
            variant === 'medium',
          'bg-success-500/10 text-success-600 dark:text-success-500': variant === 'low',
          'border border-gray-300 text-gray-700 dark:border-gray-600 dark:text-gray-300':
            variant === 'outline',
          'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-200': variant === 'default',
        },
        className
      )}
      {...props}
    />
  );
}
