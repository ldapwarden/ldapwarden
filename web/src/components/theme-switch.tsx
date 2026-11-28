import { Sun, Moon, Monitor } from 'lucide-react'
import { DropdownMenuRadioGroup } from '@/components/ui/dropdown-menu'
import * as DropdownMenuPrimitive from '@radix-ui/react-dropdown-menu'
import { useTheme, type Theme } from '@/lib/theme'
import { cn } from '@/lib/utils'

const OPTIONS: { value: Theme; label: string; icon: typeof Sun }[] = [
  { value: 'system', label: 'System', icon: Monitor },
  { value: 'light', label: 'Light', icon: Sun },
  { value: 'dark', label: 'Dark', icon: Moon },
]

/**
 * The theme choice, as a row inside the account menu: "Theme" and three
 * segments. It used to be its own button in the navbar, a whole slot spent on a
 * setting changed once.
 *
 * Built from the menu's own radio items rather than plain buttons, so the arrow
 * keys reach it like every other entry and a screen reader announces a radio
 * group. Choosing keeps the menu open: the point is to see the result.
 */
export function ThemeSwitch() {
  const { theme, setTheme } = useTheme()

  return (
    <div className="flex items-center justify-between gap-2 px-2 py-1.5">
      <span className="text-sm" id="theme-switch-label">
        Theme
      </span>
      <DropdownMenuRadioGroup
        value={theme}
        onValueChange={(value) => setTheme(value as Theme)}
        aria-labelledby="theme-switch-label"
        className="flex rounded-md border p-0.5"
      >
        {OPTIONS.map(({ value, label, icon: Icon }) => (
          <DropdownMenuPrimitive.RadioItem
            key={value}
            value={value}
            aria-label={label}
            title={label}
            onSelect={(event) => event.preventDefault()}
            className={cn(
              'flex h-6 w-7 cursor-pointer items-center justify-center rounded-sm text-muted-foreground outline-hidden transition-colors',
              'focus:bg-accent focus:text-accent-foreground',
              'data-[state=checked]:bg-secondary data-[state=checked]:text-foreground',
            )}
          >
            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
          </DropdownMenuPrimitive.RadioItem>
        ))}
      </DropdownMenuRadioGroup>
    </div>
  )
}
