"use client";

// A row of radio buttons to pick a list's status filter.
export function StatusTabs<T extends string>({ value, options, onChange, label }: { value: T; options: { value: T; label: string }[]; onChange: (v: T) => void; label: string }) {
  return (
    <fieldset className="flex flex-wrap gap-4 text-sm">
      <legend className="sr-only">{label}</legend>
      {options.map((o) => (
        <label key={o.value} className="flex items-center gap-1.5">
          <input type="radio" name={label} checked={value === o.value} onChange={() => onChange(o.value)} />
          {o.label}
        </label>
      ))}
    </fieldset>
  );
}
