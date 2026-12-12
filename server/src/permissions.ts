import { db } from './db.js';

export const permissionKeys = [
  'manage_server',
  'manage_channels',
  'manage_roles',
  'create_invite',
  'kick_members',
  'ban_members',
  'moderate_voice',
  'manage_reports'
] as const;
export type PermissionKey = typeof permissionKeys[number];
export type RolePermissions = Record<PermissionKey, boolean>;

const defaults: Record<'admin'|'moderator'|'member', RolePermissions> = {
  admin: { manage_server:true, manage_channels:true, manage_roles:true, create_invite:true, kick_members:true, ban_members:true, moderate_voice:true, manage_reports:true },
  moderator: { manage_server:false, manage_channels:false, manage_roles:false, create_invite:false, kick_members:true, ban_members:true, moderate_voice:true, manage_reports:true },
  member: { manage_server:false, manage_channels:false, manage_roles:false, create_invite:false, kick_members:false, ban_members:false, moderate_voice:false, manage_reports:false }
};

export async function getRolePermissions(serverId:string, role:string):Promise<RolePermissions> {
  if(role==='owner') return { manage_server:true,manage_channels:true,manage_roles:true,create_invite:true,kick_members:true,ban_members:true,moderate_voice:true,manage_reports:true };
  if(!(role in defaults)) return defaults.member;
  const result=await db.query<{permissions:Partial<RolePermissions>}>(
    'SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',[serverId,role]
  );
  return { ...defaults[role as keyof typeof defaults], ...(result.rows[0]?.permissions ?? {}) };
}

export async function hasPermission(serverId:string,userId:string,permission:PermissionKey):Promise<boolean> {
  const result=await db.query<{role:string}>(
    `SELECT m.role FROM community_members m
     WHERE m.server_id=$1 AND m.user_id=$2
       AND NOT EXISTS (
         SELECT 1 FROM community_bans b
         WHERE b.server_id=m.server_id AND b.user_id=m.user_id
           AND (b.expires_at IS NULL OR b.expires_at>now())
       )`,
    [serverId,userId]
  );
  const role=result.rows[0]?.role;
  if(!role) return false;
  return (await getRolePermissions(serverId,role))[permission];
}
