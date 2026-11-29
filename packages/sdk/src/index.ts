export {
  BridgeToPageMessageSchema,
  PageToBridgeMessageSchema,
  SAUTH_BRIDGE_SOURCE,
  SAUTH_PAGE_SOURCE,
  type BridgeToPageMessage,
  type PageToBridgeMessage,
} from './bridge';

export { SAuthClient, SAuthError } from './client';

export {
  SAP1_PROTOCOL_VERSION,
  Sap1AuthRequestSchema,
  Sap1SignedPresentationSchema,
  type Sap1AuthRequest,
  type Sap1SignedPresentation,
} from '@sauth/protocol';
