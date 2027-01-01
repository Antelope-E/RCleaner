import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown } from 'lucide-react';

export interface CustomSelectOption<T extends string = string> {
  value: T;
  label: string;
  description?: string;
  disabled?: boolean;
}

export interface CustomSelectProps<T extends string = string> {
  value: T;
  onChange: (value: T) => void;
  options: ReadonlyArray<CustomSelectOption<T>>;
  disabled?: boolean;
  size?: 'sm' | 'md';
  className?: string;
  menuClassName?: string;
  ariaLabel?: string;
  placeholder?: string;
}

interface MenuCoords {
  top: number;
  left: number;
  width: number;
  maxHeight: number;
  openUp: boolean;
}

const VIEWPORT_MARGIN = 8;
const MENU_GAP = 4;
const MAX_MENU_HEIGHT = 280;

export function CustomSelect<T extends string = string>({
  value,
  onChange,
  options,
  disabled = false,
  size = 'md',
  className = '',
  menuClassName = '',
  ariaLabel,
  placeholder = '请选择…',
}: CustomSelectProps<T>) {
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const listboxId = useId();

  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<MenuCoords | null>(null);
  const [activeIndex, setActiveIndex] = useState<number>(-1);

  const selectedIndex = useMemo(
    () => options.findIndex((opt) => opt.value === value),
    [options, value],
  );
  const selectedOption = selectedIndex >= 0 ? options[selectedIndex] : null;

  const findNextEnabled = useCallback(
    (start: number, step: 1 | -1): number => {
      if (options.length === 0) return -1;
      for (let i = 0; i < options.length; i += 1) {
        const idx = (start + step * i + options.length * 2) % options.length;
        if (!options[idx].disabled) return idx;
      }
      return -1;
    },
    [options],
  );

  const findEdgeEnabled = useCallback(
    (fromStart: boolean): number => {
      if (fromStart) {
        return options.findIndex((o) => !o.disabled);
      }
      for (let i = options.length - 1; i >= 0; i -= 1) {
        if (!options[i].disabled) return i;
      }
      return -1;
    },
    [options],
  );

  const computePosition = useCallback(() => {
    const el = triggerRef.current;
    if (!el) return null;
    const rect = el.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const spaceBelow = Math.max(0, vh - rect.bottom - MENU_GAP - VIEWPORT_MARGIN);
    const spaceAbove = Math.max(0, rect.top - MENU_GAP - VIEWPORT_MARGIN);
    const openUp = spaceBelow < 160 && spaceAbove > spaceBelow;
    const maxHeight = Math.min(
      MAX_MENU_HEIGHT,
      Math.max(96, openUp ? spaceAbove : spaceBelow),
    );
    const width = Math.min(Math.max(rect.width, 120), vw - VIEWPORT_MARGIN * 2);
    const left = Math.min(
      Math.max(VIEWPORT_MARGIN, rect.left),
      Math.max(VIEWPORT_MARGIN, vw - width - VIEWPORT_MARGIN),
    );
    const top = openUp
      ? Math.max(VIEWPORT_MARGIN, rect.top - MENU_GAP)
      : Math.min(vh - VIEWPORT_MARGIN, rect.bottom + MENU_GAP);
    return { top, left, width, maxHeight, openUp };
  }, []);

  const openMenu = useCallback(() => {
    if (disabled || options.length === 0) return;
    const pos = computePosition();
    if (!pos) return;
    setCoords(pos);
    const initial =
      selectedIndex >= 0 && !options[selectedIndex].disabled
        ? selectedIndex
        : findEdgeEnabled(true);
    setActiveIndex(initial);
    setOpen(true);
  }, [computePosition, disabled, findEdgeEnabled, options, selectedIndex]);

  const closeMenu = useCallback((returnFocus = false) => {
    setOpen(false);
    if (returnFocus) {
      triggerRef.current?.focus();
    }
  }, []);

  const selectIndex = useCallback(
    (idx: number) => {
      const opt = options[idx];
      if (!opt || opt.disabled) return;
      if (opt.value !== value) {
        onChange(opt.value);
      }
      closeMenu(true);
    },
    [closeMenu, onChange, options, value],
  );

  useLayoutEffect(() => {
    if (!open) return;
    const pos = computePosition();
    if (pos) setCoords(pos);
  }, [open, computePosition, options.length]);

  useLayoutEffect(() => {
    if (!open || !coords || !menuRef.current) return;
    const measuredWidth = menuRef.current.getBoundingClientRect().width;
    const vw = window.innerWidth;
    const clampedLeft = Math.min(
      Math.max(VIEWPORT_MARGIN, coords.left),
      Math.max(VIEWPORT_MARGIN, vw - measuredWidth - VIEWPORT_MARGIN),
    );
    if (Math.abs(clampedLeft - coords.left) > 0.5) {
      setCoords((prev) => (prev ? { ...prev, left: clampedLeft } : prev));
    }
  }, [open, coords]);

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (
        (target && triggerRef.current?.contains(target)) ||
        (target && menuRef.current?.contains(target))
      ) {
        return;
      }
      closeMenu(false);
    };

    const handleResize = () => closeMenu(false);
    const handleScroll = (e: Event) => {
      const target = e.target as Node | null;
      if (target && menuRef.current?.contains(target)) {
        return;
      }
      closeMenu(false);
    };

    document.addEventListener('pointerdown', handlePointerDown, true);
    window.addEventListener('resize', handleResize);
    window.addEventListener('scroll', handleScroll, true);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown, true);
      window.removeEventListener('resize', handleResize);
      window.removeEventListener('scroll', handleScroll, true);
    };
  }, [open, closeMenu]);

  useEffect(() => {
    if (!open || activeIndex < 0) return;
    const optEl = menuRef.current?.querySelector<HTMLElement>(
      `[data-option-index="${activeIndex}"]`,
    );
    optEl?.scrollIntoView({ block: 'nearest' });
  }, [open, activeIndex]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;
    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openMenu();
      }
      return;
    }

    switch (e.key) {
      case 'Escape':
        e.preventDefault();
        e.stopPropagation();
        closeMenu(true);
        break;
      case 'Tab':
        closeMenu(false);
        break;
      case 'ArrowDown':
        e.preventDefault();
        setActiveIndex((prev) => findNextEnabled(prev < 0 ? 0 : prev + 1, 1));
        break;
      case 'ArrowUp':
        e.preventDefault();
        setActiveIndex((prev) =>
          findNextEnabled(prev < 0 ? options.length - 1 : prev - 1, -1),
        );
        break;
      case 'Home':
        e.preventDefault();
        setActiveIndex(findEdgeEnabled(true));
        break;
      case 'End':
        e.preventDefault();
        setActiveIndex(findEdgeEnabled(false));
        break;
      case 'Enter':
      case ' ':
        e.preventDefault();
        if (activeIndex >= 0) selectIndex(activeIndex);
        break;
      default:
        break;
    }
  };

  const sizeClass = size === 'sm' ? 'h-8 px-2.5 text-xs' : 'h-9 px-3 text-xs';

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        aria-label={ariaLabel}
        disabled={disabled}
        onClick={() => (open ? closeMenu(false) : openMenu())}
        onKeyDown={handleKeyDown}
        className={`inline-flex items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg-card)] text-left text-[var(--text-primary)] transition-colors hover:border-[var(--border-strong)] focus:border-[var(--accent)] focus:outline-none disabled:cursor-not-allowed disabled:opacity-50 ${sizeClass} ${
          open ? 'border-[var(--accent)]' : ''
        } ${className}`}
      >
        <span
          className={`min-w-0 flex-1 truncate ${
            selectedOption ? 'text-[var(--text-primary)]' : 'text-[var(--text-muted)]'
          }`}
        >
          {selectedOption ? selectedOption.label : placeholder}
        </span>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 text-[var(--text-muted)] transition-transform duration-150 ${
            open ? 'rotate-180' : ''
          }`}
          strokeWidth={1.75}
        />
      </button>

      {open && coords && typeof document !== 'undefined'
        ? createPortal(
            <div
              ref={menuRef}
              id={listboxId}
              role="listbox"
              aria-label={ariaLabel}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  e.preventDefault();
                  e.stopPropagation();
                  closeMenu(true);
                }
              }}
              style={{
                position: 'fixed',
                left: `${coords.left}px`,
                top: `${coords.top}px`,
                minWidth: `${coords.width}px`,
                maxWidth: `calc(100vw - ${VIEWPORT_MARGIN * 2}px)`,
                maxHeight: `${coords.maxHeight}px`,
                transform: coords.openUp ? 'translateY(-100%)' : undefined,
              }}
              className={`z-[120] overflow-y-auto rounded-[10px] border border-[var(--border)] bg-[var(--bg-card)] p-1 shadow-lg ${menuClassName}`}
            >
              {options.map((opt, idx) => {
                const isSelected = opt.value === value;
                const isActive = idx === activeIndex;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    tabIndex={-1}
                    title={opt.label}
                    aria-selected={isSelected}
                    disabled={opt.disabled}
                    data-option-index={idx}
                    onMouseEnter={() => {
                      if (!opt.disabled) setActiveIndex(idx);
                    }}
                    onClick={() => selectIndex(idx)}
                    className={`flex w-full items-center justify-between gap-2 rounded-[6px] px-2.5 py-1.5 text-left text-xs transition-colors ${
                      opt.disabled
                        ? 'cursor-not-allowed opacity-50'
                        : isSelected
                          ? 'bg-[var(--accent-soft)] font-medium text-[var(--accent)]'
                          : isActive
                            ? 'bg-[var(--bg-hover)] text-[var(--text-primary)]'
                            : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]'
                    }`}
                  >
                    <span className="min-w-0 flex-1">
                      <span className="block truncate">{opt.label}</span>
                      {opt.description ? (
                        <span className="block truncate text-[10.5px] font-normal text-[var(--text-muted)]">
                          {opt.description}
                        </span>
                      ) : null}
                    </span>
                    {isSelected ? (
                      <Check className="h-3.5 w-3.5 shrink-0 text-[var(--accent)]" strokeWidth={2} />
                    ) : null}
                  </button>
                );
              })}
            </div>,
            document.body,
          )
        : null}
    </>
  );
}
