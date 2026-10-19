export type Environment = 'development' | 'production'

export const publicOrigins: Record<Environment, string> = {
  development: 'https://dev.sudo.kevin.moe',
  production: 'https://sudo.kevin.moe',
}

export function environmentForOrigin(origin: string): Environment | null {
  if (origin === publicOrigins.production) return 'production'
  if (origin === publicOrigins.development) return 'development'
  return null
}

export function operatorAccess(origin: string, path: string) {
  const environment = environmentForOrigin(origin)
  const productionOperator =
    environment === 'production' && ['/operator/alerts', '/operator/alerts/'].includes(path)
  return {
    canAcknowledge: environment === 'development' || productionOperator,
    operatorApi: productionOperator,
  }
}
