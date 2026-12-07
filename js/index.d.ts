export type AudioInput = Buffer | Uint8Array | ArrayBuffer | Blob;

export interface VoxiraClientOptions {
  apiKey?: string;
  baseUrl?: string;
  tenantId?: string;
  timeoutMs?: number;
}

export interface EnrollParams {
  userId: string;
  clips: AudioInput[];
  anchorWord1: string;
  anchorWord2: string;
  consent?: boolean;
  captureMeta?: string | Record<string, unknown>;
}

export interface VerifyParams {
  challengeId: string;
  audio: AudioInput;
  filename?: string;
  captureMeta?: string | Record<string, unknown>;
}

export interface VerifyResponse {
  status: 'PASS' | 'STEP_UP_REQUIRED' | 'RETRY' | 'DENY';
  verified: boolean;
  user_id?: string;
  verification_jwt?: string;
  jwt_expires_at?: number;
  jwt_alg?: 'ES256';
  jwks_url?: string;
  capture_integrity?: 'verified' | 'server_upload' | 'flagged' | 'blocked';
  step_up?: {
    challenge_id: string;
    digits: string;
    word_grid: string[];
    instruction: string;
    expires_in_sec: number;
    attempts_remaining: number;
  };
  retry?: {
    challenge_id: string;
    digits: string;
    word_grid?: string[] | null;
    instruction: string;
    expires_in_sec: number;
    attempts_remaining: number;
  };
  message: string;
}

export interface VoxiraJwtClaims {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  verified: boolean;
  tenant_id: string;
  challenge_id: string;
  auth_level: 'AAL2_PRIMARY' | 'AAL2_STEP_UP';
  amr: string[];
  capture_integrity: string;
  risk_flags: string[];
}

export class VoxiraError extends Error {
  statusCode: number;
  payload: unknown;
}

export class VoxiraClient {
  constructor(options?: VoxiraClientOptions);
  getAnchorWords(userId: string): Promise<{ count: number; pick_required: number; words: string[] }>;
  checkUsername(userId: string): Promise<{ available: boolean; owned_by_you: boolean; normalized: string; reason: string }>;
  listVoiceprints(): Promise<{ count: number; limit: number | null; voiceprints: Array<Record<string, unknown>> }>;
  enroll(params: EnrollParams): Promise<Record<string, unknown>>;
  startChallenge(userId: string): Promise<{ challenge_id: string; stage: string; digits: string; instruction: string; expires_in_sec: number }>;
  verify(params: VerifyParams): Promise<VerifyResponse>;
  eraseVoiceprint(userId: string): Promise<{ status: string; user_id: string }>;
  verifyJwt(token: string, opts?: { audience?: string; expectedUserId?: string; issuer?: string }): Promise<VoxiraJwtClaims>;
}

export function voxiraJwtMiddleware(
  client: VoxiraClient,
  opts?: { audience?: string; headerName?: string }
): (req: any, res: any, next: any) => Promise<void>;
