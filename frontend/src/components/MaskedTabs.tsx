import { Tabs, type TabItem } from "./ui";

export interface MaskedTabItem extends TabItem {
  requires?: string;
}

export interface MaskedTabsProps {
  tabs: MaskedTabItem[];
  permissions: Record<string, boolean>;
  value: string;
  onChange: (value: string) => void;
  className?: string;
}

/**
 * Tabs filtered by RBAC permissions: any tab whose required permission is not granted is
 * removed from the DOM entirely (e.g. SAC Exploit Notes / VA Raw Evidence for DEV_INFRA).
 */
export function MaskedTabs({ tabs, permissions, value, onChange, className }: MaskedTabsProps) {
  const visible = tabs.filter((tab) => !tab.requires || permissions[tab.requires] === true);
  if (visible.length === 0) {
    return null;
  }
  return <Tabs items={visible} value={value} onChange={onChange} className={className} />;
}
