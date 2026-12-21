"""Synthetic local fixtures copied from R21 test helper; never Ubuntu evidence."""
import r21_ajax_contract as c
def synthetic(arm='B',replicate=1,count=3):
    # Synthetic local contract fixture; NOT an observation from Ubuntu.
    paths=['/','/favicon.ico','/about.html']
    messages=[{'result_id':str(i+1),'message':{'id':str(i+1),
              'requestHeader':'GET http://day03-target:8080'+path+' HTTP/1.1\r\nHost: day03-target:8080\r\n'}}
              for i,path in enumerate(paths[:count])]
    operations=['core.view.version','spider.action.scan','spider.view.status',
                'pscan.view.recordsToScan','ajaxSpider.action.scan',
                'ajaxSpider.view.status','ajaxSpider.view.results'] + (
               ['core.view.message']*count+['pscan.view.recordsToScan'])
    status={
      'schema':'stage70-zap-focused-v75pid-v1',
      'overall':'ZAP_FOCUSED_LAB_PASS_NOT_PRODUCTION','target':c.TARGET,
      'day04':'NOT_RUN','stage71':'NOT_OPENED','production':'BLOCKED/NO-GO',
      'active_scan':False,'spider':'PASS_100_PERCENT',
      'ajax_spider':'PASS_COMPLETED_FIREFOX_HEADLESS',
      'passive':'PASS_DRAINED_AFTER_SPIDER_AND_AJAX',
      'api_trace':[{'operation':op,'result':'PASS'} for op in operations],
      'checks':{
       'api_ready':'PASS','git_pinned':'PASS','docker_images':'PASS',
       'internal_docker_network':'PASS',
       'zap_fixture_context':'PASS_EXACT_INTERNAL_TARGET_REGEX',
       'cleanup':'PASS','ajax_browser':'firefox-headless',
       'ajax_in_scope_result_count':count,'ajax_number_of_results':count,
       'ajax_observed_running':True,
       'v75_ab':{'status':'BUDGET_ENFORCED','arm':arm,
                 'pid_budget':c.ARMS[arm],'replicate':replicate},
       'v75_container_pid_numeric_after':{'pids_max':c.ARMS[arm],'seccomp':2,
                 'no_new_privs':1,'pids_denied':0},
       'ajax_diagnostic':{
         'browser_selected':'firefox-headless','scan_started_api':'PASS',
         'ajax_observed_running':True,'ajax_number_of_results':count,
         'ajax_status_history':['running','stopped'],
         'real_webdriver_session_probe':{'webdriver_session_created':True,
            'fixture_navigation_confirmed':True,'failure_category':'NONE'},
         'r9_ajax_message_id_lookup':{'method':'ZAP_CORE_VIEW_MESSAGE_READONLY',
                   'attempts':count,'resolved':count},
       }
      }
    }
    return status,messages

