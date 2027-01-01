import logo64 from '../assets/brand-logo-64.png';
import logo128 from '../assets/brand-logo-128.png';

interface BrandLogoProps {
  size?: number;
  className?: string;
}

/** Renders the pre-baked RCleaner brand mark at crisp 64px or 128px resolution. */
export function BrandLogo({ size = 18, className = '' }: BrandLogoProps) {
  return (
    <img
      src={size <= 24 ? logo64 : logo128}
      width={size}
      height={size}
      alt=""
      aria-hidden="true"
      draggable={false}
      decoding="async"
      className={`shrink-0 select-none ${className}`}
    />
  );
}
