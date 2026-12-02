import type {
  AutomationModuleDescriptor,
  InternalModulePermissionBatchEvaluationRequest,
  InternalModulePermissionBatchEvaluationResponse,
  InternalModulePermissionEvaluationRequest,
  InternalModulePermissionEvaluationResponse,
} from '@pichu/contracts';
import { Types } from 'mongoose';
import {
  createVerifiedExternalResourceBinding,
  resourceAuthorization,
  type AuthorizationDecision,
  type ResourceAuthorizationService,
} from './resource-authorization.service.js';

export interface AutomationPermissionEvaluationInput {
  readonly pathVehicleId: Types.ObjectId;
  readonly request: InternalModulePermissionEvaluationRequest;
  readonly moduleDescriptor?: AutomationModuleDescriptor;
}

export interface AutomationPermissionBatchEvaluationInput {
  readonly pathVehicleId: Types.ObjectId;
  readonly request: InternalModulePermissionBatchEvaluationRequest;
}

export interface AutomationAuthorizationService {
  evaluate(
    input: AutomationPermissionEvaluationInput,
  ): Promise<InternalModulePermissionEvaluationResponse>;
  evaluateBatch(
    input: AutomationPermissionBatchEvaluationInput,
  ): Promise<InternalModulePermissionBatchEvaluationResponse>;
}

function denied(
  reason: Exclude<AuthorizationDecision, { allowed: true }>['reason'],
): InternalModulePermissionEvaluationResponse {
  return { allowed: false, reason };
}

function toResponse(decision: AuthorizationDecision): InternalModulePermissionEvaluationResponse {
  return decision.allowed
    ? { allowed: true, membershipId: decision.membershipId.toHexString() }
    : { allowed: false, reason: decision.reason };
}

export function createAutomationAuthorizationService(
  authorization: ResourceAuthorizationService,
): AutomationAuthorizationService {
  return {
    async evaluate(input) {
      const { pathVehicleId, request, moduleDescriptor } = input;
      if (request.channel !== 'ONLINE' || request.vehicleId !== pathVehicleId.toHexString()) {
        return denied('INVALID_CONTEXT');
      }

      const actorUserId = new Types.ObjectId(request.userId);
      if (request.resource.type === 'VEHICLE') {
        if (moduleDescriptor !== undefined) {
          return denied('INVALID_SCOPE');
        }
        const decision = await authorization.evaluate({
          actorUserId,
          vehicleId: pathVehicleId,
          permission: request.permission,
          channel: 'ONLINE',
          resource: { type: 'VEHICLE' },
        });
        return request.permission === 'vehicle:manage' &&
          decision.allowed &&
          decision.source !== 'OWNER_ROLE'
          ? denied('OWNER_PERMISSION_FORBIDDEN')
          : toResponse(decision);
      }

      if (
        moduleDescriptor === undefined ||
        moduleDescriptor.moduleId !== request.resource.moduleId ||
        moduleDescriptor.vehicleId !== pathVehicleId.toHexString()
      ) {
        return denied('UNVERIFIED_EXTERNAL_RESOURCE');
      }

      const moduleId = new Types.ObjectId(request.resource.moduleId);
      const binding = createVerifiedExternalResourceBinding({
        scopeType: 'MODULE',
        resourceId: moduleId,
        vehicleId: pathVehicleId,
        isActive: request.resource.isActive,
      });
      return toResponse(
        await authorization.evaluate({
          actorUserId,
          vehicleId: pathVehicleId,
          permission: request.permission,
          channel: 'ONLINE',
          resource: { type: 'MODULE', resourceId: moduleId, binding },
        }),
      );
    },
    async evaluateBatch(input) {
      const { pathVehicleId, request } = input;
      const ids = new Set(request.modules.map((module) => module.moduleId));
      const invalidContext =
        request.channel !== 'ONLINE' ||
        request.vehicleId !== pathVehicleId.toHexString() ||
        ids.size !== request.modules.length ||
        request.modules.some(
          (module) =>
            module.moduleDescriptor.moduleId !== module.moduleId ||
            module.moduleDescriptor.vehicleId !== request.vehicleId,
        );
      if (invalidContext) {
        return {
          results: request.modules.map((module) => ({
            moduleId: module.moduleId,
            decision: denied('INVALID_CONTEXT'),
          })),
        };
      }

      const decisions = await authorization.evaluateModulePermissionsBatch({
        actorUserId: new Types.ObjectId(request.userId),
        vehicleId: pathVehicleId,
        channel: 'ONLINE',
        permission: request.permission,
        items: request.modules.map((module) => {
          const moduleId = new Types.ObjectId(module.moduleId);
          return {
            moduleId,
            binding: createVerifiedExternalResourceBinding({
              scopeType: 'MODULE',
              resourceId: moduleId,
              vehicleId: pathVehicleId,
              isActive: module.isActive,
            }),
          };
        }),
      });
      return {
        results: request.modules.map((module, index) => ({
          moduleId: module.moduleId,
          decision: toResponse(decisions[index]!),
        })),
      };
    },
  };
}

export const automationAuthorization = createAutomationAuthorizationService(resourceAuthorization);
