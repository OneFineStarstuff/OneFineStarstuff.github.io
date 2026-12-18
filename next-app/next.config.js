const nextConfig = {
  turbopack: {
    root: __dirname
  },
  experimental: {
    serverActions: {
      allowedOrigins: ['*']
    }
  },
  reactStrictMode: true,
  images: {
    unoptimized: true
  }
}

module.exports = nextConfig
