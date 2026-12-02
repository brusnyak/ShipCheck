import { useEffect, useRef, useState } from 'react';
import { ChevronDown, CreditCard, LogIn, LogOut, User as UserIcon, Webhook } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

interface TopBarProps {
  currentPath: string;
  onNavigate: (path: string) => void;
}

export function TopBar({ currentPath, onNavigate }: TopBarProps) {
  const { user, account, plan, loading, openSignInModal, signOutUser } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [menuOpen]);

  const handleNavClick = (e: React.MouseEvent<HTMLAnchorElement>, path: string) => {
    if (path.startsWith('/#')) {
      const hash = path.slice(2);
      if (currentPath === '/') {
        e.preventDefault();
        document.getElementById(hash)?.scrollIntoView({ behavior: 'smooth' });
        return;
      }
      e.preventDefault();
      onNavigate('/');
      setTimeout(() => {
        document.getElementById(hash)?.scrollIntoView({ behavior: 'smooth' });
      }, 120);
      return;
    }
    e.preventDefault();
    onNavigate(path);
  };

  const displayName =
    account?.displayName || user?.displayName || user?.email?.split('@')[0] || 'Account';
  const initials = displayName
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() || '')
    .join('');

  return (
    <header className="sticky top-0 z-30 border-b border-zinc-200 dark:border-zinc-800/90 bg-zinc-50/90 dark:bg-zinc-950/90 backdrop-blur-md">
      <div className="max-w-7xl mx-auto px-4 sm:px-10 h-16 sm:h-18 flex items-center justify-between gap-4 sm:gap-8">
        <a
          href="/"
          onClick={(e) => handleNavClick(e, '/')}
          className="text-lg font-bold tracking-tight text-zinc-900 dark:text-zinc-50 whitespace-nowrap shrink-0 hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors"
        >
          ShipCheck
        </a>

        <nav className="hidden md:flex items-center gap-6 text-sm font-medium">
          <a
            href="/"
            onClick={(e) => handleNavClick(e, '/')}
            className={`whitespace-nowrap shrink-0 transition-colors hover:underline underline-offset-4 ${
              currentPath === '/'
                ? 'text-zinc-900 dark:text-zinc-50'
                : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
            }`}
          >
            Scanner
          </a>
          <a
            href="/projects"
            onClick={(e) => handleNavClick(e, '/projects')}
            className={`whitespace-nowrap shrink-0 transition-colors hover:underline underline-offset-4 ${
              currentPath.startsWith('/projects')
                ? 'text-zinc-900 dark:text-zinc-50'
                : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
            }`}
          >
            Projects
          </a>
          <a
            href="/agents"
            onClick={(e) => handleNavClick(e, '/agents')}
            className={`whitespace-nowrap shrink-0 transition-colors hover:underline underline-offset-4 ${
              currentPath.startsWith('/agents')
                ? 'text-zinc-900 dark:text-zinc-50'
                : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
            }`}
          >
            Agents &amp; MCP
          </a>
          <a
            href="/pricing"
            onClick={(e) => handleNavClick(e, '/pricing')}
            className={`whitespace-nowrap shrink-0 transition-colors hover:underline underline-offset-4 ${
              currentPath.startsWith('/pricing')
                ? 'text-zinc-900 dark:text-zinc-50'
                : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
            }`}
          >
            Pricing
          </a>
        </nav>

        <div className="flex items-center gap-3 shrink-0">
          {loading ? (
            <div className="h-9 w-28 rounded-lg bg-zinc-200 dark:bg-zinc-900 border border-zinc-300 dark:border-zinc-800 animate-pulse" />
          ) : user ? (
            <div className="relative" ref={menuRef}>
              <button
                type="button"
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                onClick={() => setMenuOpen((prev) => !prev)}
                className="inline-flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-900 dark:text-zinc-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {user.photoURL ? (
                  <img
                    src={user.photoURL}
                    alt={displayName}
                    referrerPolicy="no-referrer"
                    className="w-6 h-6 rounded-full object-cover shrink-0"
                  />
                ) : (
                  <span className="w-6 h-6 rounded-full bg-emerald-600/15 dark:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 flex items-center justify-center text-[11px] font-bold shrink-0">
                    {initials || 'SC'}
                  </span>
                )}
                <span className="hidden sm:inline-block truncate max-w-[120px] font-medium">
                  {displayName}
                </span>
                {plan && (
                  <span className="hidden md:inline-block text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                    · {plan.name}
                  </span>
                )}
                <ChevronDown className="w-3.5 h-3.5 text-zinc-500 dark:text-zinc-400 shrink-0" />
              </button>

              {menuOpen && (
                <div
                  role="menu"
                  className="absolute right-0 mt-2 w-60 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-xl py-1.5 z-40"
                >
                  <div className="px-4 py-2.5 border-b border-zinc-200 dark:border-zinc-800 space-y-0.5">
                    <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                      {displayName}
                    </div>
                    <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 truncate">
                      {user.email || 'Signed-in user'}
                    </div>
                  </div>

                  <div className="py-1">
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setMenuOpen(false);
                        onNavigate('/account');
                      }}
                      className="w-full px-4 py-2 text-left text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 inline-flex items-center gap-2.5 cursor-pointer"
                    >
                      <UserIcon className="w-3.5 h-3.5 text-zinc-500" />
                      Account &amp; Usage
                    </button>
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setMenuOpen(false);
                        onNavigate('/projects');
                      }}
                      className="w-full px-4 py-2 text-left text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 inline-flex items-center gap-2.5 cursor-pointer"
                    >
                      <Webhook className="w-3.5 h-3.5 text-zinc-500" />
                      Projects &amp; Webhooks
                    </button>
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setMenuOpen(false);
                        onNavigate('/pricing');
                      }}
                      className="w-full px-4 py-2 text-left text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 inline-flex items-center gap-2.5 cursor-pointer"
                    >
                      <CreditCard className="w-3.5 h-3.5 text-zinc-500" />
                      Billing &amp; Plans
                    </button>
                  </div>

                  <div className="pt-1 border-t border-zinc-200 dark:border-zinc-800">
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setMenuOpen(false);
                        void signOutUser();
                      }}
                      className="w-full px-4 py-2 text-left text-xs font-medium text-rose-700 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 inline-flex items-center gap-2.5 cursor-pointer"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      Sign Out
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <button
              type="button"
              onClick={openSignInModal}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 dark:bg-emerald-600 dark:hover:bg-emerald-500 text-xs font-semibold text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <LogIn className="w-3.5 h-3.5" />
              Sign In
            </button>
          )}
        </div>
      </div>

      <nav
        aria-label="Mobile navigation"
        className="md:hidden border-t border-zinc-200/80 dark:border-zinc-800/80 px-4 py-2 flex items-center justify-between gap-3 text-xs font-medium overflow-x-auto"
      >
        <a
          href="/"
          onClick={(e) => handleNavClick(e, '/')}
          className={`whitespace-nowrap shrink-0 transition-colors ${
            currentPath === '/'
              ? 'text-zinc-900 dark:text-zinc-50 font-semibold'
              : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
          }`}
        >
          Scanner
        </a>
        <a
          href="/projects"
          onClick={(e) => handleNavClick(e, '/projects')}
          className={`whitespace-nowrap shrink-0 transition-colors ${
            currentPath.startsWith('/projects')
              ? 'text-zinc-900 dark:text-zinc-50 font-semibold'
              : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
          }`}
        >
          Projects
        </a>
        <a
          href="/agents"
          onClick={(e) => handleNavClick(e, '/agents')}
          className={`whitespace-nowrap shrink-0 transition-colors ${
            currentPath.startsWith('/agents')
              ? 'text-zinc-900 dark:text-zinc-50 font-semibold'
              : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
          }`}
        >
          Agents &amp; MCP
        </a>
        <a
          href="/pricing"
          onClick={(e) => handleNavClick(e, '/pricing')}
          className={`whitespace-nowrap shrink-0 transition-colors ${
            currentPath.startsWith('/pricing')
              ? 'text-zinc-900 dark:text-zinc-50 font-semibold'
              : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
          }`}
        >
          Pricing
        </a>
      </nav>
    </header>
  );
}
