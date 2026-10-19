import { describe, expect, it } from 'vitest'
import { environmentForOrigin, operatorAccess } from '../src/environment'

describe('reviewed environment and operator entry points', () => {
  it('recognizes only the exact HTTPS origins', () => {
    expect(environmentForOrigin('https://sudo.kevin.moe')).toBe('production')
    expect(environmentForOrigin('https://dev.sudo.kevin.moe')).toBe('development')
    for (const origin of [
      'http://sudo.kevin.moe',
      'https://sudo.kevin.moe.attacker.invalid',
      'https://sudo.kevin.moe:8443',
      'https://other.invalid',
    ]) {
      expect(environmentForOrigin(origin)).toBeNull()
      expect(operatorAccess(origin, '/operator/alerts/').canAcknowledge).toBe(false)
    }
  })
  it('keeps public production alerts read-only and selects the authenticated write route', () => {
    expect(operatorAccess('https://sudo.kevin.moe', '/alerts/')).toEqual({
      canAcknowledge: false,
      operatorApi: false,
    })
    expect(operatorAccess('https://sudo.kevin.moe', '/operator/alerts/')).toEqual({
      canAcknowledge: true,
      operatorApi: true,
    })
    expect(operatorAccess('https://dev.sudo.kevin.moe', '/alerts/')).toEqual({
      canAcknowledge: true,
      operatorApi: false,
    })
  })
})
