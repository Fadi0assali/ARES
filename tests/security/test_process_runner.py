import time
import pytest
from core.plugin_manager.process_runner import ProcessPluginRunner
from scope.manager import ScopeManager
from sdk import Asset, BasePlugin, PluginResult

class QuickPlugin(BasePlugin):
    def run(self, ctx, targets):
        return PluginResult(assets=[Asset('domain', 'new.example.com', source='child')])

class SlowPlugin(BasePlugin):
    def run(self, ctx, targets):
        time.sleep(2)
        return PluginResult()

def test_process_runner_returns_plugin_result():
    runner=ProcessPluginRunner(memory_bytes=2*1024*1024*1024)
    scope=ScopeManager.from_text('example.com\n*.example.com')
    result=runner.run(QuickPlugin, {}, 'test', scope, [Asset('domain','example.com')], 3)
    assert result.assets[0].value=='new.example.com'

def test_process_runner_terminates_timeout():
    runner=ProcessPluginRunner(memory_bytes=2*1024*1024*1024)
    scope=ScopeManager.from_text('example.com')
    start=time.monotonic()
    with pytest.raises(TimeoutError):
        runner.run(SlowPlugin, {}, 'test', scope, [Asset('domain','example.com')], .1)
    assert time.monotonic()-start < 1
