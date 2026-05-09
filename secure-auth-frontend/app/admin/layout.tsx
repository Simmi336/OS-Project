import DashLayout from '../dashboard/layout';
import { ReactNode } from 'react';
export default function AdminLayout({ children }: { children: ReactNode }) {
  return <DashLayout>{children}</DashLayout>;
}
