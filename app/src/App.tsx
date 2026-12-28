import { useState, useEffect, useRef } from 'react'
import { io } from 'socket.io-client'
import { RiskHistory, Drift, Audit } from '@/components/Insights'
import { exportRows, PUBLIC_PREVIEW, API_BASE_URL, getToken, loadDashboard } from '@/lib/api'
import {
  Shield, AlertTriangle, Users, Activity,
  Clock,
  Bell, Menu, X,
  UserCheck, BarChart3, Eye, Download, Loader2, LogOut
} from 'lucide-react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Progress } from '@/components/ui/progress'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'

import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow
} from '@/components/ui/table'
import { AuthProvider } from '@/components/AuthContext'
import { useAuth } from '@/hooks/use-auth'
import { LoginModal } from '@/components/LoginModal'
import { AlertDetailModal } from '@/components/AlertDetailModal'
import { UserProfileModal } from '@/components/UserProfileModal'
import { FilterDropdown } from '@/components/FilterDropdown'
import { mlAPI, dashboardAPI, alertsAPI, usersAPI, exportToCSV } from '@/lib/api'
import { RiskGauge } from '@/components/RiskGauge'
import './App.css'

// Types
interface AlertItem {
  id: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  title: string
  user: string
  timestamp: string
  status: string
  risk_score: number
}

interface UserRisk {
  id: number
  username: string
  risk_score: number
  risk_level: string
  last_activity: string
  is_flagged: boolean
}

function Session() {
  const { user } = useAuth()
  const [open, setOpen] = useState(false)
  if (user) return <AppContent key={user.id} />
  return (
    <main className="min-h-screen grid place-items-center bg-slate-950 text-slate-100">
      <div className="max-w-lg p-8 space-y-5">
        <Shield className="text-cyan-400 h-12 w-12" />
        <h1 className="text-3xl font-bold">BTIS Security Operations</h1>
        <p className="text-slate-400">Sign in to review behavioral risk, investigate alerts and monitor model health.</p>
        <Button onClick={() => setOpen(true)}>Sign in</Button>
        <LoginModal open={open} onOpenChange={setOpen} />
      </div>
    </main>
  )
}

// Main App Content (uses auth context)
function AppContent() {
  const { user, logout } = useAuth()
  const [sidebarOpen, setSidebarOpen] = useState(() => window.innerWidth >= 1024)
  const [activeTab, setActiveTab] = useState('overview')

  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null)
  const [alertModalOpen, setAlertModalOpen] = useState(false)
  const [selectedUser, setSelectedUser] = useState<UserRisk | null>(null)
  const [userModalOpen, setUserModalOpen] = useState(false)
  const [severityFilter, setSeverityFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [isRetraining, setIsRetraining] = useState(false)
  const [snapshot, setSnapshot] = useState<Awaited<ReturnType<typeof loadDashboard>> | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [connected, setConnected] = useState(false)
  const [revision, setRevision] = useState(0)
  const [page, setPage] = useState(1)
  const [userPage, setUserPage] = useState(1)
  const lastCount = useRef<number | null>(null)
  const [notifications, setNotifications] = useState(false)
  const [search, setSearch] = useState('')
  const [simulating, setSimulating] = useState(false)
  const refresh = () => setRevision(value => value + 1)

  useEffect(() => {
    if (PUBLIC_PREVIEW) return
    const socket = io(new URL(API_BASE_URL, location.origin).origin, {auth: {token: getToken()}})
    socket.on('connect', () => { setConnected(true); refresh() })
    socket.on('disconnect', () => setConnected(false))
    socket.on('alerts_changed', refresh)
    return () => { socket.disconnect() }
  }, [])

  useEffect(() => {
    let cancelled = false
    let timer: number
    async function read() {
      try {
        const result = await loadDashboard(
          activeTab === 'alerts' ? page : 1,
          activeTab === 'alerts' ? {search, status: statusFilter, severity: severityFilter} : {},
          activeTab === 'users' ? userPage : 1,
          activeTab === 'audit' && user?.role !== 'operator'
        )
        if (!cancelled) {
          if (activeTab === 'alerts' && page > Math.max(1, result.alertPages)) setPage(Math.max(1, result.alertPages))
          if (activeTab === 'users' && userPage > Math.max(1, result.userPages)) setUserPage(Math.max(1, result.userPages))
          const before = lastCount.current
          lastCount.current = result.newCount
          if (before !== null && result.newCount > before && notifications) {
            try {
              new Notification(PUBLIC_PREVIEW ? 'BTIS demo' : 'BTIS', {body: 'New alerts are ready for review.'})
            } catch { setNotifications(false) }
          }
          setSnapshot(result)
          setError('')
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Dashboard unavailable')
      } finally {
        if (!cancelled && !PUBLIC_PREVIEW) timer = window.setTimeout(read, 30000)
      }
    }
    timer = window.setTimeout(read, activeTab === 'alerts' && search ? 220 : 0)
    return () => { cancelled = true; window.clearTimeout(timer) }
  }, [revision, activeTab, page, search, severityFilter, statusFilter, userPage, user?.role, notifications])

  if (!snapshot) return (
    <main className="grid min-h-screen place-content-center gap-4 bg-slate-950 text-white">
      <p role="status">{error || 'Loading dashboard...'}</p>
      {error && <Button onClick={refresh}>Retry</Button>}
      <Button onClick={logout}>Sign out</Button>
    </main>
  )
  const { overview, alerts, users: usersAtRisk, model } = snapshot
  const stats = {
    total_users: overview.users.total, active_users: overview.users.active_now,
    flagged_users: overview.users.flagged, total_alerts: overview.alerts.total,
    critical_alerts: overview.alerts.by_severity.critical || 0,
    avg_risk_score: overview.risk.avg_score,
  }
  const canEdit = user?.role === 'admin' || user?.role === 'analyst'
  const chartData = ['low', 'medium', 'high', 'critical'].map(name => ({
    name, current: overview.risk.by_level[name] || 0,
  }))
  const {newCount, counts: alertCounts, alertPages: pages, userPages} = snapshot
  const evaluation = model.evaluation
  const selectedAlertTab = severityFilter
  const currentPage = page
  const total = Object.values(alertCounts).reduce((sum, n) => sum + n, 0)

  async function toggleNotifications() {
    if (notifications) return setNotifications(false)
    if (!('Notification' in window) || await Notification.requestPermission() !== 'granted') {
      setNotice('Notifications unavailable. Check browser permissions.')
      return
    }
    setNotifications(true)
  }

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'bg-red-600 text-white'
      case 'high': return 'bg-orange-500 text-white'
      case 'medium': return 'bg-yellow-500 text-black'
      case 'low': return 'bg-green-500 text-white'
      default: return 'bg-gray-500 text-white'
    }
  }

  const getRiskColor = (score: number) => {
    if (score >= 75) return 'text-red-500'
    if (score >= 50) return 'text-orange-500'
    if (score >= 25) return 'text-yellow-500'
    return 'text-green-500'
  }

  const getProgressColor = (score: number) => {
    if (score >= 75) return 'bg-slate-700 [&>div]:bg-red-600'
    if (score >= 50) return 'bg-slate-700 [&>div]:bg-orange-500'
    if (score >= 25) return 'bg-slate-700 [&>div]:bg-yellow-500'
    return 'bg-slate-700 [&>div]:bg-green-500'
  }

  // Handle alert view
  const handleViewAlert = (alert: AlertItem) => {
    setSelectedAlert(alert)
    setAlertModalOpen(true)
  }

  async function perform(action: () => Promise<unknown>) {
    setNotice('')
    try {
      await action()
      refresh()
    } catch (err) {
      window.alert(err instanceof Error ? err.message : 'Operation failed')
    }
  }

  // Handle user view
  const handleViewUser = (user: UserRisk) => {
    setSelectedUser(user)
    setUserModalOpen(true)
  }

  // Handle export to CSV
  const handleExport = async () => {
    try {
      const rows = await exportRows({search, status: statusFilter, severity: severityFilter})
      if (!rows.length) return setNotice('No alerts match these filters.')
      exportToCSV(rows.map(a => ({
      'Alert ID': a.id,
      'Severity': a.severity,
      'Title': a.title,
      'User': a.user,
      'Risk Score': a.risk_score,
      'Status': a.status,
      'Timestamp': a.timestamp
      })), 'btis-alerts-export.csv')
    } catch { setNotice('Could not export the matching alerts.') }
  }

  const handleRetrainModels = async () => {
    setIsRetraining(true)
    await perform(async () => {
      await mlAPI.train()
      setNotice('Training completed. Model statistics refreshed.')
    })
    setIsRetraining(false)
  }

  const handleSimulateThreat = async () => {
    setSimulating(true)
    await perform(async () => {
      const result = await dashboardAPI.simulate()
      if (PUBLIC_PREVIEW) { setActiveTab('overview'); setPage(1); setSearch(''); setStatusFilter('all'); setSeverityFilter('all') }
      setNotice((PUBLIC_PREVIEW ? 'Replayed ' : 'Demo recorded ') + result.logs_created + ' events, ' + result.anomalies +
        ' anomalies and a risk score of ' + result.new_risk_score + '/100.')
    })
    setSimulating(false)
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <AlertDetailModal
        alert={selectedAlert}
        open={alertModalOpen}
        onOpenChange={setAlertModalOpen}
        onStatusChange={refresh}
      />
      <UserProfileModal
        user={selectedUser}
        open={userModalOpen}
        onOpenChange={setUserModalOpen}
        key={selectedUser?.id}
        onUserUpdate={refresh}
      />

      {/* Header */}
      <header className="bg-slate-900 border-b border-slate-800 sticky top-0 z-50">
        <div className="flex items-center justify-between px-4 py-3">
          <div className="flex items-center gap-1 md:gap-3">
            <Button
              variant="ghost"
              size="icon"
              onClick={() => setSidebarOpen(!sidebarOpen)}
              className="lg:hidden" aria-label="Toggle navigation"
            >
              {sidebarOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </Button>
            <div className="flex items-center gap-2">
              <Shield className="hidden sm:block h-8 w-8 text-cyan-500" />
              <div>
                <h1 className="text-xl font-bold tracking-tight">BTIS</h1>
                <p className="hidden md:block text-xs text-slate-400">Behavioral Threat Intelligence System</p>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1 md:gap-4">
            {overview.demo && (PUBLIC_PREVIEW || user?.role === 'admin') && (
              <Button variant="destructive" disabled={simulating} onClick={handleSimulateThreat}>
                {PUBLIC_PREVIEW ? 'Replay incident' : simulating ? 'Scoring...' : 'Simulate threat'}
              </Button>
            )}
            <div className="hidden md:block text-sm text-slate-300">
              {PUBLIC_PREVIEW ? 'Recorded demo' : error ? 'Data stale' : connected ? 'Live alerts' : 'Polling every 30s'}
            </div>
            <Button aria-label="View alerts" variant="ghost" size="icon" onClick={() => setActiveTab('alerts')}>
              <Bell className="h-5 w-5" /> {newCount}
            </Button>
            <span className="hidden md:block text-sm">{user?.username}</span>
            {PUBLIC_PREVIEW ? <Button variant="outline" onClick={logout}>Reset</Button> : <Button aria-label="Sign out" variant="ghost" size="icon" onClick={logout}>
              <LogOut className="h-4 w-4" />
            </Button>}
          </div>
        </div>
      </header>

      <div className="flex">
        {/* Sidebar */}
        <aside className={`${sidebarOpen ? 'w-64' : 'w-0'} fixed lg:static z-30 shrink-0 transition-all duration-300 bg-slate-900 border-r border-slate-800 min-h-[calc(100vh-64px)] overflow-hidden`}>
          <nav className="p-4 space-y-2" onClick={() => { if (window.innerWidth < 1024) setSidebarOpen(false) }}>
            <Button
              variant={activeTab === 'overview' ? 'default' : 'ghost'}
              className="w-full justify-start gap-3"
              onClick={() => setActiveTab('overview')}
            >
              <Activity className="h-4 w-4" />
              Overview
            </Button>
            <Button
              variant={activeTab === 'alerts' ? 'default' : 'ghost'}
              className="w-full justify-start gap-3"
              onClick={() => setActiveTab('alerts')}
            >
              <AlertTriangle className="h-4 w-4" />
              Alerts
              <Badge variant="destructive" className="ml-auto">{newCount}</Badge>
            </Button>
            <Button
              variant={activeTab === 'users' ? 'default' : 'ghost'}
              className="w-full justify-start gap-3"
              onClick={() => setActiveTab('users')}
            >
              <Users className="h-4 w-4" />
              Users at Risk
            </Button>
            <Button
              variant={activeTab === 'behavior' ? 'default' : 'ghost'}
              className="w-full justify-start gap-3"
              onClick={() => setActiveTab('behavior')}
            >
              <Eye className="h-4 w-4" />
              Behavior Analysis
            </Button>
            <Button
              variant={activeTab === 'ml' ? 'default' : 'ghost'}
              className="w-full justify-start gap-3"
              onClick={() => setActiveTab('ml')}
            >
              <BarChart3 className="h-4 w-4" />
              ML Models
            </Button>
            {canEdit && <Button variant={activeTab === 'audit' ? 'default' : 'ghost'}
              className="w-full justify-start gap-3" onClick={() => setActiveTab('audit')}>
              <Clock className="h-4 w-4" /> Analyst activity
            </Button>}
          </nav>

          <div className="p-4 border-t border-slate-800">
            <div className="space-y-3">
              <p className="text-xs font-medium text-slate-400 uppercase">System Status</p>
              <p className="text-sm">Model {model.trained ? 'trained' : 'untrained'}</p>
              <p className="text-sm capitalize">{user?.role} access</p>
              <Button variant="outline" size="sm" onClick={toggleNotifications} aria-pressed={notifications}>
                <Bell className="h-4 w-4" /> {notifications ? 'Alerts enabled' : 'Enable notifications'}
              </Button>
            </div>
          </div>
        </aside>

        {/* Main Content */}
        <main className="flex-1 min-w-0 p-4 md:p-6 overflow-auto">
          {overview.demo && <p className="mb-4 text-amber-300">{PUBLIC_PREVIEW ? 'Synthetic demo · Replay the recorded incident to investigate an alert. Changes stay in this tab until reset or reload.' : 'Demo mode · Synthetic events and evaluation data'}</p>}
          {error && <p role="alert" className="text-red-400 mb-4">Showing stale data. {error} <Button onClick={refresh}>Retry</Button></p>}
          {notice && <p role="status" className="mb-4 text-cyan-300">{notice}</p>}
          {activeTab === 'audit' && canEdit && <Audit actions={snapshot.actions} />}
          {activeTab === 'overview' && (
            <div className="space-y-6">
              {/* Page Title */}
              <div className="flex flex-wrap gap-3 items-center justify-between">
                <div>
                  <h2 className="text-2xl font-bold">SOC Dashboard</h2>
                  <p className="text-slate-400">{PUBLIC_PREVIEW ? 'Behavioral risk and alert investigation' : 'Real-time threat monitoring and behavioral analysis'}</p>
                </div>
                <div className="flex items-center gap-2 text-sm text-slate-400">
                  <Button variant="outline" size="sm" onClick={async () => {
                    try {
                      const {downloadReport} = await import('@/lib/report')
                      await downloadReport(overview, model)
                    } catch { setNotice('PDF generation failed. Try again.') }
                  }}><Download className="h-4 w-4" /> PDF report</Button>
                  <Clock className="h-4 w-4" />
                  {PUBLIC_PREVIEW ? 'Recorded ' + overview.timestamp.slice(0, 10) : 'Last updated: ' + new Date(overview.timestamp + 'Z').toLocaleTimeString()}
                </div>
              </div>

              {!model.trained && <p className="text-amber-300">Model untrained. New events have no prediction.</p>}
              {overview.critical_alerts.map((item, index) => (
                <p key={index} className="rounded-md bg-red-950 p-3 text-red-200">
                  <strong className="uppercase">{item.severity}</strong> · {item.title}
                </p>
              ))}

              {/* Stats Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                <Card className="bg-slate-900 border-slate-800">
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm font-medium text-slate-400">Total Users</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="flex items-center justify-between">
                      <div className="text-3xl font-bold">{stats.total_users}</div>
                      <Users className="hidden sm:block h-8 w-8 text-cyan-500" />
                    </div>
                    <p className="text-xs text-slate-500 mt-1">{stats.active_users} currently active</p>
                  </CardContent>
                </Card>

                <Card className="bg-slate-900 border-slate-800">
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm font-medium text-slate-400">Alerts · 24h</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="flex items-center justify-between">
                      <div className="text-3xl font-bold text-orange-500">{stats.total_alerts}</div>
                      <Bell className="h-8 w-8 text-orange-500" />
                    </div>
                    <p className="text-xs text-slate-500 mt-1">{stats.critical_alerts} critical</p>
                  </CardContent>
                </Card>

                <Card className="bg-slate-900 border-slate-800">
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm font-medium text-slate-400">Flagged Users</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="flex items-center justify-between">
                      <div className="text-3xl font-bold text-red-500">{stats.flagged_users}</div>
                      <UserCheck className="h-8 w-8 text-red-500" />
                    </div>
                    <p className="text-xs text-slate-500 mt-1">Marked for review</p>
                  </CardContent>
                </Card>

                <Card className="bg-slate-900 border-slate-800">
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm font-medium text-slate-400">Average Risk</CardTitle>
                  </CardHeader>
                  <CardContent>
                    {overview.risk.total_users ? <RiskGauge score={stats.avg_risk_score} /> : <p>No scores yet</p>}
                  </CardContent>
                </Card>
              </div>

              {/* Main Content Grid */}
              <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
                {/* Recent Alerts */}
                <Card className="xl:col-span-2 bg-slate-900 border-slate-800">
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <CardTitle className="flex items-center gap-2">
                        <AlertTriangle className="h-5 w-5 text-orange-500" />
                        Recent Alerts
                      </CardTitle>
                      <Button variant="outline" size="sm" onClick={() => setActiveTab('alerts')}>
                        View All
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <Table>
                      <TableHeader>
                        <TableRow className="border-slate-800">
                          <TableHead>Severity</TableHead>
                          <TableHead>Alert</TableHead>
                          <TableHead>User</TableHead>
                          <TableHead>Risk Score</TableHead>
                          <TableHead>Time</TableHead>
                          <TableHead>Status</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {!alerts.length && <TableRow><TableCell colSpan={6}>No alerts yet</TableCell></TableRow>}
                        {alerts.slice(0, 5).map((alert) => (
                          <TableRow
                            key={alert.id}
                            className="border-slate-800 cursor-pointer hover:bg-slate-800/50"
                            onClick={() => handleViewAlert(alert)}
                          >
                            <TableCell>
                              <Badge className={getSeverityColor(alert.severity)}>
                                {alert.severity.toUpperCase()}
                              </Badge>
                            </TableCell>
                            <TableCell className="font-medium">{alert.title}</TableCell>
                            <TableCell>{alert.user}</TableCell>
                            <TableCell>
                              <span className={getRiskColor(alert.risk_score)}>
                                {alert.risk_score}
                              </span>
                            </TableCell>
                            <TableCell className="text-slate-400">{alert.timestamp}</TableCell>
                            <TableCell>
                              <Badge variant="outline" className="capitalize">
                                {alert.status}
                              </Badge>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </CardContent>
                </Card>

                {/* Behavior Comparison Chart */}
                <Card className="bg-slate-900 border-slate-800">
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <Activity className="h-5 w-5 text-cyan-500" />
                      Users by risk level
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {chartData.map(({name, current}) => (
                        <div key={name} className="grid grid-cols-[4rem_1fr_2rem] items-center gap-2 text-sm">
                          <span className="capitalize text-slate-300">{name}</span>
                          <div className="rounded-full bg-slate-800 overflow-hidden">
                            <div className={'h-2 rounded-full ' + getSeverityColor(name)}
                              style={{width: (100 * current / (overview.risk.total_users || 1)) + '%'}} />
                          </div>
                          <span className="text-right tabular-nums">{current}</span>
                        </div>
                      ))}
                      <p className="text-xs text-slate-400">{overview.risk.total_users} of {stats.total_users} users scored</p>
                    </div>
                  </CardContent>
                </Card>
              </div>

              <RiskHistory history={overview.history} />
              {/* Users at Risk */}
              <Card className="bg-slate-900 border-slate-800">
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <CardTitle className="flex items-center gap-2">
                      <Users className="h-5 w-5 text-red-500" />
                      Users at Risk
                    </CardTitle>
                    <Button variant="outline" size="sm" onClick={() => setActiveTab('users')}>
                      View All Users
                    </Button>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    {!usersAtRisk.length && <p>No elevated scores.</p>}
                {usersAtRisk.map((user) => (
                      <div
                        key={user.id}
                        className={`p-4 rounded-lg border cursor-pointer hover:bg-slate-800/70 transition-colors ${
                          user.is_flagged ? 'bg-red-950/30 border-red-600/50' : 'bg-slate-800/50 border-slate-700'
                        }`}
                        onClick={() => handleViewUser(user)}
                      >
                        <div className="flex items-center justify-between mb-3">
                          <div className="flex items-center gap-2">
                            <div className="w-10 h-10 rounded-full bg-slate-700 flex items-center justify-center">
                              <span className="text-sm font-medium">
                                {user.username.split('.').map(n => n[0]).join('').toUpperCase()}
                              </span>
                            </div>
                            <div>
                              <p className="font-medium">{user.username}</p>
                              {user.is_flagged && (
                                <Badge variant="destructive" className="text-xs">FLAGGED</Badge>
                              )}
                            </div>
                          </div>
                          <div className={`text-2xl font-bold ${getRiskColor(user.risk_score)}`}>
                            {user.risk_score}
                          </div>
                        </div>
                        <Progress
                          value={user.risk_score}
                          className={`h-2 ${getProgressColor(user.risk_score)}`}
                        />
                        <div className="flex items-center justify-between mt-3 text-xs text-slate-400">
                          <span>Risk Level: <span className="capitalize">{user.risk_level}</span></span>
                          <span>{user.last_activity}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {activeTab === 'alerts' && (
            <div className="space-y-6">
              <div className="flex flex-wrap gap-3 items-center justify-between">
                <div>
                  <h2 className="text-2xl font-bold">Security Alerts</h2>
                  <p className="text-slate-400">Manage and respond to security alerts</p>
                </div>
                <div className="flex gap-2">
                  <FilterDropdown
                    severityFilter={severityFilter}
                    onSeverityChange={value => { setSeverityFilter(value); setPage(1) }}
                    statusFilter={statusFilter}
                    onStatusChange={value => { setStatusFilter(value); setPage(1) }}
                  />
                  <Button variant="outline" onClick={handleExport}>
                    <Download className="h-4 w-4 mr-2" />
                    Export
                  </Button>
                </div>
              </div>

              <input aria-label="Search alerts" className="bg-slate-900 border border-slate-700 rounded-md p-2 w-full"
                placeholder="Search by user, ID or alert" value={search} onChange={e => { setSearch(e.target.value); setPage(1) }} />
              <Tabs value={selectedAlertTab} onValueChange={value => { setSeverityFilter(value); setPage(1) }} className="w-full">
                <TabsList className="bg-slate-900 border border-slate-800 flex-wrap h-auto">
                  <TabsTrigger value="all">All ({total})</TabsTrigger>
                  <TabsTrigger value="critical">Critical ({alertCounts.critical ?? 0})</TabsTrigger>
                  <TabsTrigger value="high">High ({alertCounts.high ?? 0})</TabsTrigger>
                  <TabsTrigger value="medium">Medium ({alertCounts.medium ?? 0})</TabsTrigger>
                  <TabsTrigger value="low">Low ({alertCounts.low ?? 0})</TabsTrigger>
                </TabsList>

                <TabsContent value={selectedAlertTab} className="mt-4">
                  <Card className="bg-slate-900 border-slate-800">
                    <CardContent className="p-0">
                      <Table>
                        <TableHeader>
                          <TableRow className="border-slate-800">
                            <TableHead>Alert ID</TableHead>
                            <TableHead>Severity</TableHead>
                            <TableHead>Title</TableHead>
                            <TableHead>User</TableHead>
                            <TableHead>Risk Score</TableHead>
                            <TableHead>Detected</TableHead>
                            <TableHead>Status</TableHead>
                            <TableHead>Actions</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {!alerts.length && <TableRow><TableCell colSpan={8}>No matching alerts.</TableCell></TableRow>}
                          {alerts.map((alert) => (
                            <TableRow key={alert.id} className="border-slate-800">
                              <TableCell className="font-mono text-xs">{alert.id}</TableCell>
                              <TableCell>
                                <Badge className={getSeverityColor(alert.severity)}>
                                  {alert.severity.toUpperCase()}
                                </Badge>
                              </TableCell>
                              <TableCell className="font-medium">{alert.title}</TableCell>
                              <TableCell>{alert.user}</TableCell>
                              <TableCell>
                                <span className={getRiskColor(alert.risk_score)}>
                                  {alert.risk_score}
                                </span>
                              </TableCell>
                              <TableCell className="text-slate-400">{alert.timestamp}</TableCell>
                              <TableCell>
                                <Badge variant="outline" className="capitalize">
                                  {alert.status}
                                </Badge>
                              </TableCell>
                              <TableCell>
                                <div className="flex gap-1">
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => handleViewAlert(alert)}
                                  >
                                    View
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => perform(() => alertsAPI.acknowledge(alert.id))}
                                    disabled={!canEdit || alert.status !== 'new'}
                                  >
                                    Ack
                                  </Button>
                                </div>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </CardContent>
                  </Card>
                  {pages > 1 && <div className="flex items-center gap-3 mt-3">
                    <Button disabled={currentPage === 1} onClick={() => setPage(currentPage - 1)}>Previous</Button>
                    {currentPage} / {pages}
                    <Button disabled={currentPage === pages} onClick={() => setPage(currentPage + 1)}>Next</Button>
                  </div>}
                </TabsContent>
              </Tabs>
            </div>
          )}

          {activeTab === 'users' && (
            <div className="space-y-6">
              <div className="flex flex-wrap gap-3 items-center justify-between">
                <div>
                  <h2 className="text-2xl font-bold">Users at Risk</h2>
                  <p className="text-slate-400">Monitor users with elevated risk scores</p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4">
                {!usersAtRisk.length && <p>No elevated scores.</p>}
                {usersAtRisk.map((user) => (
                  <Card key={user.id} className={`bg-slate-900 border-slate-800 ${
                    user.is_flagged ? 'border-red-600/50' : ''
                  }`}>
                    <CardContent className="p-6">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-4">
                          <div className="w-16 h-16 rounded-full bg-slate-700 flex items-center justify-center">
                            <span className="text-xl font-medium">
                              {user.username.split('.').map(n => n[0]).join('').toUpperCase()}
                            </span>
                          </div>
                          <div>
                            <div className="flex items-center gap-2">
                              <h3 className="text-lg font-semibold">{user.username}</h3>
                              {user.is_flagged && (
                                <Badge variant="destructive">FLAGGED</Badge>
                              )}
                            </div>
                            <p className="text-sm text-slate-400">User ID: {user.id}</p>
                            <p className="text-sm text-slate-400">Last Login: {user.last_activity}</p>
                          </div>
                        </div>

                        <div className="text-right">
                          <div className={`text-4xl font-bold ${getRiskColor(user.risk_score)}`}>
                            {user.risk_score}
                          </div>
                          <p className="text-sm text-slate-400 capitalize">{user.risk_level} Risk</p>
                        </div>
                      </div>

                      <div className="mt-4">
                        <div className="flex items-center justify-between text-sm mb-2">
                          <span className="text-slate-400">Risk Score</span>
                          <span className={getRiskColor(user.risk_score)}>{user.risk_score}/100</span>
                        </div>
                        <Progress
                          value={user.risk_score}
                          className={`h-3 ${getProgressColor(user.risk_score)}`}
                        />
                      </div>

                      <div className="mt-4 flex gap-2">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => handleViewUser(user)}
                        >
                          Profile and timeline
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={!canEdit}
                          onClick={() => perform(() => usersAPI.flag(user.id, !user.is_flagged))}
                        >
                          {user.is_flagged ? 'Unflag' : 'Flag User'}
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
              {userPages > 1 && <div className="flex items-center gap-3">
                <Button disabled={userPage <= 1} onClick={() => setUserPage(userPage - 1)}>Previous</Button>
                {userPage} / {userPages}
                <Button disabled={userPage >= userPages} onClick={() => setUserPage(userPage + 1)}>Next</Button>
              </div>}
            </div>
          )}

          {activeTab === 'behavior' && (
            <Card className="bg-slate-900 border-slate-800">
              <CardHeader><CardTitle>Latest activity · 24h UTC</CardTitle></CardHeader>
              <CardContent>
                {!overview.recent_activity.length && <p>No activity recorded.</p>}
                {overview.recent_activity.map(event => (
                  <div key={event.id} className="grid gap-3 md:grid-cols-4 py-3 border-b border-slate-800">
                    <span>{event.timestamp.slice(0,19)}</span>
                    <strong>{event.username}</strong>
                    <span>{event.action_type.replaceAll('_', ' ')}</span>
                    <span>{!event.processed ? 'Unscored' : event.is_anomalous ? 'Anomaly' : 'Normal'}</span>
                  </div>
                ))}
              </CardContent>
            </Card>
          )}
          {activeTab === 'ml' && (
            <div className="space-y-5">
              <div className="flex items-center justify-between">
                <h2 className="font-bold text-2xl">Isolation Forest</h2>
                {user?.role === 'admin' && <Button onClick={handleRetrainModels} disabled={isRetraining}>
                  {isRetraining && <Loader2 className="animate-spin" />} Retrain models
                </Button>}
              </div>
              <Card className="bg-slate-900 border-slate-800">
                <CardHeader><CardTitle>Global model</CardTitle></CardHeader>
                <CardContent className="space-y-3">
                  <p>{model.trained ? 'Trained ' + new Date(model.trained_at || '').toLocaleString() : 'Untrained · collect at least 10 eligible events'}</p>
                  <p>{model.samples || 0} training events · {model.user_models} user models</p>
                  <p className="flex flex-wrap gap-2">{model.feature_columns.map(feature => <span className="rounded-md bg-slate-800 text-slate-300 text-sm px-3 py-1" key={feature}>{feature.replaceAll('_', ' ')}</span>)}</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-900 border-slate-800">
                <CardHeader><CardTitle>Evaluation</CardTitle></CardHeader>
                <CardContent>
                  {evaluation ? (
                    <div className="space-y-4">
                      <p>Held-out synthetic examples · {evaluation.samples} events</p>
                      <div className="grid sm:grid-cols-3 gap-4">
                        {[
                          ['Precision', (evaluation.precision * 100).toFixed(1) + '%'],
                          ['Recall', (evaluation.recall * 100).toFixed(1) + '%'],
                          ['F1 score', evaluation.f1.toFixed(3)]
                        ].map(([name, value]) => (
                          <div key={name} className="rounded-lg bg-slate-800/70 px-5 py-4">
                            <div className="text-slate-300 text-sm">{name}</div>
                            <strong className="text-cyan-400 text-3xl tabular-nums">{value}</strong>
                          </div>
                        ))}
                      </div>
                      <Table>
                        <TableHeader>
                          <TableRow><TableHead>Confusion matrix</TableHead><TableHead>Predicted anomaly</TableHead><TableHead>Predicted normal</TableHead></TableRow>
                        </TableHeader>
                        <TableBody>
                          <TableRow><TableCell>Actual anomaly</TableCell><TableCell className="text-green-400">{evaluation.tp} true positives</TableCell><TableCell className="text-amber-300">{evaluation.fn} false negatives</TableCell></TableRow>
                          <TableRow><TableCell>Actual normal</TableCell><TableCell className="text-amber-300">{evaluation.fp} false positives</TableCell><TableCell className="text-green-400">{evaluation.tn} true negatives</TableCell></TableRow>
                        </TableBody>
                      </Table>
                      <p className="text-sm text-slate-400">These results describe a scripted scenario. Performance on real activity is unknown.</p>
                    </div>
                  ) : <p>No labeled evaluation available.</p>}
                </CardContent>
              </Card>
              <Drift drift={overview.drift} />
            </div>
          )}
        </main>
      </div>
    </div>
  )
}

// Wrap with AuthProvider
function App() {
  return (
    <AuthProvider>
      <Session />
    </AuthProvider>
  )
}

export default App
