import {
  Activity,
  Box,
  Boxes,
  Database,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  ListOrdered,
  Lock,
  Monitor,
  Network,
  Router,
  Server,
  Shield,
  ShieldCheck,
  Smartphone,
  User,
  Zap,
  type LucideIcon,
} from "lucide-react";

const ICON_MAP: Record<string, LucideIcon> = {
  person: User,
  user: User,
  client: Smartphone,
  web: Monitor,
  globe: Globe,
  firewall: Shield,
  proxy: ShieldCheck,
  lb: Network,
  gateway: Network,
  vpn: Router,
  service: Boxes,
  k8s: Box,
  pod: Box,
  sidecar: Layers,
  vm: Server,
  db: Database,
  cache: Zap,
  queue: ListOrdered,
  storage: HardDrive,
  identity: KeyRound,
  vault: Lock,
  siem: Activity,
};

export function AssetIcon({ iconKey, size = 15, className }: { iconKey: string; size?: number; className?: string }) {
  const Icon = ICON_MAP[iconKey] ?? Boxes;
  return <Icon size={size} strokeWidth={1.75} className={className} aria-hidden="true" />;
}
