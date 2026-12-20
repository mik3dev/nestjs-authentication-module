export type User = {
  id: string;
  email: string;
  passwordHash: string;
  roles: string[];
  scopes: string[];
  banned: boolean;
};

export type NewUser = {
  email: string;
  passwordHash: string;
  roles?: string[];
  scopes?: string[];
};
