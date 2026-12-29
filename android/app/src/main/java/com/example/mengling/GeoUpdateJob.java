package com.example.mengling;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;

/** 由系统在非计费网络调度。用户未打开开关时不注册任务。 */
public final class GeoUpdateJob extends JobService {
  private static final int JOB = 0x4d4c47;
  private volatile Thread worker;

  static boolean enable(Context c, boolean enabled) {
    JobScheduler jobs = (JobScheduler) c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
    SharedPreferences prefs = GeoDownload.prefs(c);
    prefs.edit().putBoolean("auto", false).apply();
    if (jobs == null) return !enabled;
    try {
      if (!enabled) {
        jobs.cancel(JOB);
        return true;
      }
      JobInfo info = new JobInfo.Builder(JOB, new ComponentName(c, GeoUpdateJob.class))
          .setPeriodic(24L * 60 * 60 * 1000)
          .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
          .setPersisted(true).build();
      if (jobs.schedule(info) != JobScheduler.RESULT_SUCCESS) return false;
      prefs.edit().putBoolean("auto", true).apply();
      return true;
    } catch (RuntimeException unavailable) {
      return false;
    }
  }

  @Override public boolean onStartJob(final JobParameters params) {
    if (!GeoDownload.prefs(this).getBoolean("auto", false)) return false;
    worker = new Thread(new Runnable() {
      public void run() {
        final Thread owner = Thread.currentThread();
        try {
          VpnSettings.initGeo(GeoUpdateJob.this);
          String rules = Routing.savedRules(getSharedPreferences("ml_ui_nodes", MODE_PRIVATE));
          GeoDownload.update(GeoUpdateJob.this, rules, true);
        } catch (Exception error) {
          if (!(error instanceof java.io.IOException))
            Diagnostics.event("vpn", "route_preflight", "geo_update_failed", -1);
        } finally {
          new android.os.Handler(getMainLooper()).post(new Runnable() {
            public void run() {
              if (worker != owner) return;
              worker = null;
              jobFinished(params, false);
            }
          });
        }
      }
    }, "ml-geo-update");
    worker.start();
    return true;
  }

  @Override public boolean onStopJob(JobParameters params) {
    Thread task = worker;
    worker = null;
    GeoDownload.cancel(task);
    return false;
  }
}
