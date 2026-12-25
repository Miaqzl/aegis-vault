import React, { useId } from 'react';

export interface FormFieldProps {
  label: React.ReactNode;
  id?: string;
  actions?: React.ReactNode;
  hideLabel?: boolean;
  bare?: boolean;
  className?: string;
  labelClassName?: string;
  style?: React.CSSProperties;
  children: (id: string) => React.ReactNode;
}

export const FormField: React.FC<FormFieldProps> = ({
  label,
  id,
  actions,
  hideLabel = false,
  bare = false,
  className,
  labelClassName,
  style,
  children,
}) => {
  const generatedId = useId();
  const fieldId = id ?? generatedId;

  if (bare) {
    return (
      <>
        <label
          htmlFor={fieldId}
          className={hideLabel ? 'sr-only' : labelClassName}
        >
          {label}
        </label>
        {children(fieldId)}
      </>
    );
  }

  return (
    <div
      className={className ? `field-group ${className}` : 'field-group'}
      style={style}
    >
      {hideLabel ? (
        <label htmlFor={fieldId} className="sr-only">
          {label}
        </label>
      ) : (
        <div
          className={
            labelClassName ? `field-label ${labelClassName}` : 'field-label'
          }
        >
          <label htmlFor={fieldId}>{label}</label>
          {actions}
        </div>
      )}
      {children(fieldId)}
    </div>
  );
};
