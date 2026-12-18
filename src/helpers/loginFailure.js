const crypto = require('crypto')
const kafkaCommunication = require('@generics/kafka-communication')

/**
 * Why a login failed. Sent to brac-utility-service so the admin email can say what went wrong.
 */
const LOGIN_FAILURE_REASONS = {
	USER_NOT_FOUND: 'USER_NOT_FOUND',
	USER_INACTIVE: 'USER_INACTIVE',
	INVALID_PASSWORD: 'INVALID_PASSWORD',
	NOT_ADMIN: 'NOT_ADMIN',
	ACTIVE_SESSION_LIMIT_EXCEEDED: 'ACTIVE_SESSION_LIMIT_EXCEEDED',
	INTERNAL_ERROR: 'INTERNAL_ERROR',
}

/**
 * Where the failed login was attempted.
 */
const LOGIN_SOURCES = {
	USER_LOGIN: 'USER_LOGIN',
	ADMIN_LOGIN: 'ADMIN_LOGIN',
}

/**
 * Tell brac-utility-service about a failed login (admin "login/access issues" email). Fire and forget: it must never
 * slow down or fail the login. Only the user id, or a hash of the identifier when no user matched, leaves this service.
 * @param {Object} params
 * @param {String} params.tenantCode - tenant code.
 * @param {Number|null} params.userId - user id when the identifier matched a user.
 * @param {String} params.identifier - email / phone / username that was tried.
 * @param {String} params.reason - one of LOGIN_FAILURE_REASONS.
 * @param {String} params.source - one of LOGIN_SOURCES.
 */
function recordLoginFailure({ tenantCode, userId = null, identifier, reason, source }) {
	try {
		kafkaCommunication
			.pushUtilityEvent({
				eventId: crypto.randomUUID(),
				eventType: 'USER_LOGIN_FAILED',
				tenantCode,
				userId: userId ? String(userId) : null,
				identifierHash: identifier
					? crypto.createHash('sha256').update(String(identifier)).digest('hex')
					: null,
				reason,
				source,
				occurredAt: new Date().toISOString(),
			})
			.catch((error) => console.error('Failed to push USER_LOGIN_FAILED to kafka:', error))
	} catch (error) {
		console.error('Failed to record USER_LOGIN_FAILED:', error)
	}
}

/**
 * When a login lookup (which filters on ACTIVE status) finds nobody, check whether the identifier belongs to a
 * user that exists but is not active, so the admin gets the real reason.
 * @param {Object} userQueries - users query module.
 * @param {Object} activeQuery - the login query that returned no user.
 * @returns {Promise<{reason: String, userId: Number|null}>}
 */
async function resolveMissingUserReason(userQueries, activeQuery) {
	try {
		const { status, ...queryWithoutStatus } = activeQuery
		const user = await userQueries.findOne(queryWithoutStatus, { attributes: ['id', 'status'] })
		if (user) return { reason: LOGIN_FAILURE_REASONS.USER_INACTIVE, userId: user.id }
	} catch (error) {
		console.error('Failed to resolve login failure reason:', error)
	}
	return { reason: LOGIN_FAILURE_REASONS.USER_NOT_FOUND, userId: null }
}

module.exports = {
	LOGIN_FAILURE_REASONS,
	LOGIN_SOURCES,
	recordLoginFailure,
	resolveMissingUserReason,
}
